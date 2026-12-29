//! Many requests at once over a transport that delivers in random order and
//! pieces.

use alloc::string::ToString;

use super::*;

/// xorshift64.
struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % end
    }
}

/// What a side still has to do on a stream.
#[derive(Default)]
struct Task {
    parts: Vec<Received>,
    content: Vec<u8>,
    sent: usize,
    is_finished: bool,
    has_ended: bool,
}

fn content(id: StreamId, side: Side) -> Vec<u8> {
    let len = id.into_u64() as usize * 97 % 3000;
    let first = id.into_u64() as usize + usize::from(side.is_server());
    (first..first + len).map(|n| n as u8).collect()
}

fn request(id: StreamId) -> Request {
    let mut request = Request::new("POST", "https", "example.com", "/");
    request.fields.push("user-agent", "random test").unwrap();
    let varying = (id.into_u64() % 28).to_string();
    request.fields.push("x-varying", varying).unwrap();
    request
}

fn response(id: StreamId) -> Response {
    let mut response = Response::new(200);
    response.fields.push("server", "random test").unwrap();
    let varying = (id.into_u64() % 20).to_string();
    response.fields.push("x-varying", varying).unwrap();
    response
}

impl Peer {
    fn work(&mut self, side: Side, id: StreamId, task: &mut Task, random: &mut Random) {
        let mut buffer = [0; 700];
        let end = 1 + random.below(buffer.len());
        match self.http.receive(&mut self.quic, id, &mut buffer[..end]) {
            Ok(Received::Data(len)) => task.content.extend_from_slice(&buffer[..len]),
            Ok(Received::End) => task.has_ended = true,
            Ok(part) => {
                if side.is_server() {
                    let sent = self.http.send_response(&mut self.quic, id, &response(id));
                    sent.unwrap();
                }
                task.parts.push(part);
            }
            Err(ReceiveError::Blocked) => {}
            Err(ReceiveError::Closed) => assert!(task.has_ended),
            Err(error) => panic!("{error}"),
        }
        if task.is_finished || (side.is_server() && task.parts.is_empty()) {
            return;
        }
        let content = content(id, side);
        match self.send_data(id, &content[task.sent..]) {
            Ok(len) => task.sent += len,
            Err(SendError::Blocked) => {}
            Err(error) => panic!("{error}"),
        }
        if task.sent == content.len() {
            self.finish(id);
            task.is_finished = true;
        }
    }
}

fn deliver_some(from: &mut Quic, to: &mut Quic, random: &mut Random) {
    let pending = from.pending();
    if !pending.is_empty() {
        let id = pending[random.below(pending.len())];
        let max = 1 + random.below(600);
        quic::deliver_stream(from, to, id, max);
    }
    let sending: Vec<StreamId> = from.sending.keys().copied().collect();
    if !sending.is_empty() {
        let id = sending[random.below(sending.len())];
        from.add_credit(id, random.below(300));
    }
}

#[test]
fn random_delivery_changes_nothing() {
    for seed in 1..=40 {
        let mut random = Random(u64::wrapping_mul(seed, 0x9e37_79b9_7f4a_7c15));
        let config = Config {
            qpack_max_table_capacity: 200 * random.below(4) as u32,
            qpack_blocked_streams: random.below(4) as u32,
            ..Config::default()
        };
        let mut client = Peer::new(Side::Client, config.clone());
        let mut server = Peer::new(Side::Server, config);
        client.quic.initial_credit = random.below(50);
        server.quic.initial_credit = random.below(50);
        client.start();
        server.start();
        let mut sides = [(client, BTreeMap::new()), (server, BTreeMap::new())];
        const COUNT: usize = 40;
        for _ in 0..200_000 {
            let [(client, _), (server, _)] = &mut sides;
            deliver_some(&mut client.quic, &mut server.quic, &mut random);
            deliver_some(&mut server.quic, &mut client.quic, &mut random);
            for (side, (peer, tasks)) in [Side::Client, Side::Server].into_iter().zip(&mut sides) {
                peer.handle_events();
                for event in peer.events() {
                    match event {
                        Event::Incoming { id } => {
                            tasks.insert(id, Task::default());
                        }
                        Event::Failed(error) => panic!("{error}"),
                        _ => {}
                    }
                }
                if side.is_client() && tasks.len() < COUNT && random.below(10) == 0 {
                    let id = StreamId::new(side, Dir::Bidi, tasks.len() as u64).unwrap();
                    assert_eq!(peer.send_request(&request(id)), id);
                    tasks.insert(id, Task::default());
                }
                if !tasks.is_empty() {
                    let index = random.below(tasks.len());
                    let (id, task) = tasks.iter_mut().nth(index).unwrap();
                    peer.work(side, *id, task, &mut random);
                }
            }
            let is_done = |task: &Task| task.has_ended && task.is_finished;
            let mut tasks = sides.iter().flat_map(|(_, tasks)| tasks.values());
            if tasks.clone().count() == 2 * COUNT && tasks.all(is_done) {
                break;
            }
        }
        for (side, (peer, tasks)) in [Side::Client, Side::Server].into_iter().zip(&sides) {
            assert!(peer.http.is_idle(), "seed {seed}");
            for (id, task) in tasks {
                assert!(task.content == content(*id, !side), "seed {seed}");
                let expected = if side.is_server() {
                    Received::Request(request(*id))
                } else {
                    Received::Response(response(*id))
                };
                assert_eq!(task.parts, [expected], "seed {seed}");
            }
        }
    }
}
