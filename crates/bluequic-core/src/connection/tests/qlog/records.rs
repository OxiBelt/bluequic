//! Reading a log back.

use core::iter::Peekable;
use core::ops::Index;
use core::str::Chars;

use alloc::string::String;
use alloc::vec::Vec;

/// A JSON value. qlog never writes `null`.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Json {
    Bool(bool),
    Number(f64),
    Text(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub(super) fn get(&self, name: &str) -> Option<&Self> {
        let Self::Object(fields) = self else {
            panic!("{name} of {self:?}");
        };
        let field = fields.iter().find(|(key, _)| key == name);
        field.map(|(_, value)| value)
    }

    pub(super) fn text(&self) -> &str {
        match self {
            Self::Text(text) => text,
            _ => panic!("{self:?} is no text"),
        }
    }

    pub(super) fn number(&self) -> f64 {
        match self {
            Self::Number(number) => *number,
            _ => panic!("{self:?} is no number"),
        }
    }

    pub(super) fn array(&self) -> &[Self] {
        match self {
            Self::Array(items) => items,
            _ => panic!("{self:?} is no array"),
        }
    }
}

impl Index<&str> for Json {
    type Output = Self;

    fn index(&self, name: &str) -> &Self {
        self.get(name)
            .unwrap_or_else(|| panic!("no {name} in {self:?}"))
    }
}

/// Reads the records of a log, each of which must be whole.
pub(super) fn records(log: &[u8]) -> Vec<Json> {
    let log = core::str::from_utf8(log).unwrap();
    if log.is_empty() {
        return Vec::new();
    }
    let records = log.strip_prefix('\u{1e}').unwrap().split('\u{1e}');
    let read = |record: &str| {
        let mut rest = record.strip_suffix('\n').unwrap().chars().peekable();
        let value = read(&mut rest);
        assert_eq!(rest.next(), None, "{record}");
        value
    };
    records.map(read).collect()
}

fn read(rest: &mut Peekable<Chars<'_>>) -> Json {
    match *rest.peek().unwrap() {
        '{' => {
            let mut fields: Vec<(String, Json)> = Vec::new();
            read_list(rest, '}', |rest| {
                let name = read_text(rest);
                assert_eq!(rest.next(), Some(':'));
                assert!(fields.iter().all(|(other, _)| *other != name), "{name}");
                fields.push((name, read(rest)));
            });
            Json::Object(fields)
        }
        '[' => {
            let mut items = Vec::new();
            read_list(rest, ']', |rest| items.push(read(rest)));
            Json::Array(items)
        }
        '"' => Json::Text(read_text(rest)),
        _ => {
            let mut word = String::new();
            while let Some(c) = rest.next_if(|c| !",]}".contains(*c)) {
                word.push(c);
            }
            match &*word {
                "true" => Json::Bool(true),
                "false" => Json::Bool(false),
                _ => Json::Number(word.parse().unwrap()),
            }
        }
    }
}

fn read_list(
    rest: &mut Peekable<Chars<'_>>,
    end: char,
    mut item: impl FnMut(&mut Peekable<Chars<'_>>),
) {
    rest.next();
    if rest.next_if_eq(&end).is_some() {
        return;
    }
    loop {
        item(rest);
        match rest.next() {
            Some(',') => {}
            next => {
                assert_eq!(next, Some(end));
                return;
            }
        }
    }
}

fn read_text(rest: &mut Peekable<Chars<'_>>) -> String {
    assert_eq!(rest.next(), Some('"'));
    let mut text = String::new();
    loop {
        match rest.next().unwrap() {
            '"' => return text,
            '\\' => match rest.next().unwrap() {
                'u' => {
                    let digits: String = rest.take(4).collect();
                    let code = u32::from_str_radix(&digits, 16).unwrap();
                    text.push(char::from_u32(code).unwrap());
                }
                c => text.push(c),
            },
            c => text.push(c),
        }
    }
}
