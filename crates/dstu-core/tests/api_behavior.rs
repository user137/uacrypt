//! T-335/D-276: runs the shared binding behavior cases (`vectors/api/behavior.json`) against
//! dstu-core itself, so the spec every binding checks itself against is first proven true of the
//! core. `layer: "binding"` cases test a binding's own argument conversion (a wrong-length byte
//! string never reaches the core's fixed-size array types; a hasher's finalize consumes it, so a
//! second call is not expressible) and are not run here; this file only checks that each of them
//! ends in an argument or state error, so nothing else hides under that label.
#![cfg(all(feature = "pwhash", feature = "selftest"))]
#![allow(deprecated)] // crypto_sign (m=163) is deprecated (T-334) but still part of the spec.

use dstu_core::{
    crypto_auth, crypto_box, crypto_box384, crypto_box512,
    crypto_generichash::{self, Kupyna256, Kupyna384, Kupyna512},
    crypto_kdf, crypto_pwhash, crypto_secretbox, crypto_secretstream, crypto_sign, crypto_sign257,
    crypto_sign431, crypto_stream, key_line, randombytes, selftest,
};
use std::collections::HashMap;

const OPERATIONS: &str = include_str!("vectors/api/operations.json");
const BEHAVIOR: &str = include_str!("vectors/api/behavior.json");
const BINDINGS: [&str; 8] = [
    "python", "nodejs", "ruby", "php", "java", "dotnet", "go", "cpp",
];

// ---- a minimal JSON reader (no serde in this crate, as for every other vector reader) ----

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn field(&self, key: &str) -> &Json {
        self.get(key)
            .unwrap_or_else(|| panic!("missing field {key}"))
    }
    fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected a string, got {other:?}"),
        }
    }
    fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("expected an array, got {other:?}"),
        }
    }
    fn fields(&self) -> &[(String, Json)] {
        match self {
            Json::Obj(f) => f,
            other => panic!("expected an object, got {other:?}"),
        }
    }
    fn int(&self) -> i64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("expected an integer, got {other:?}"),
        }
    }
}

/// Parses trusted, checked-in JSON. Recursive: nesting in the two spec files is at most 6
/// levels deep, so the depth is bounded by the files themselves, not by outside input.
struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn parse(text: &str) -> Json {
        let mut p = Parser {
            s: text.as_bytes(),
            i: 0,
        };
        let v = p.value();
        p.ws();
        assert_eq!(p.i, p.s.len(), "trailing data in JSON");
        v
    }
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn eat(&mut self, c: u8) {
        self.ws();
        assert_eq!(self.s.get(self.i), Some(&c), "expected {}", c as char);
        self.i += 1;
    }
    fn value(&mut self) -> Json {
        self.ws();
        match self.s[self.i] {
            b'{' => {
                self.i += 1;
                let mut fields = Vec::new();
                self.ws();
                if self.s[self.i] == b'}' {
                    self.i += 1;
                    return Json::Obj(fields);
                }
                loop {
                    self.ws();
                    let k = self.string();
                    self.eat(b':');
                    fields.push((k, self.value()));
                    self.ws();
                    self.i += 1;
                    if self.s[self.i - 1] == b'}' {
                        return Json::Obj(fields);
                    }
                    assert_eq!(self.s[self.i - 1], b',');
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.s[self.i] == b']' {
                    self.i += 1;
                    return Json::Arr(items);
                }
                loop {
                    items.push(self.value());
                    self.ws();
                    self.i += 1;
                    if self.s[self.i - 1] == b']' {
                        return Json::Arr(items);
                    }
                    assert_eq!(self.s[self.i - 1], b',');
                }
            }
            b'"' => Json::Str(self.string()),
            b't' => self.word("true", Json::Bool(true)),
            b'f' => self.word("false", Json::Bool(false)),
            b'n' => self.word("null", Json::Null),
            _ => {
                let start = self.i;
                while self.i < self.s.len()
                    && (self.s[self.i] == b'-' || self.s[self.i].is_ascii_digit())
                {
                    self.i += 1;
                }
                let text = std::str::from_utf8(&self.s[start..self.i]).expect("ascii");
                Json::Num(text.parse().expect("integer"))
            }
        }
    }
    fn word(&mut self, w: &str, v: Json) -> Json {
        assert!(self.s[self.i..].starts_with(w.as_bytes()));
        self.i += w.len();
        v
    }
    fn string(&mut self) -> String {
        assert_eq!(self.s[self.i], b'"');
        self.i += 1;
        let mut out = Vec::new();
        while self.s[self.i] != b'"' {
            if self.s[self.i] == b'\\' {
                self.i += 1;
                out.push(match self.s[self.i] {
                    b'n' => b'\n',
                    b't' => b'\t',
                    c @ (b'"' | b'\\' | b'/') => c,
                    c => panic!("unsupported escape \\{}", c as char),
                });
            } else {
                out.push(self.s[self.i]);
            }
            self.i += 1;
        }
        self.i += 1;
        String::from_utf8(out).expect("utf-8")
    }
}

// ---- the core-side dispatcher ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Category {
    Argument,
    Crypto,
    State,
}

#[derive(Debug, Clone)]
enum Arg {
    Bytes(Vec<u8>),
    Int(i64),
}

#[derive(Debug, Clone, PartialEq)]
enum Out {
    Unit,
    Bool(bool),
    Bytes(Vec<u8>),
}

type Outcome = Result<Out, Category>;

fn bytes(a: &Arg) -> &[u8] {
    match a {
        Arg::Bytes(b) => b,
        Arg::Int(_) => panic!("expected bytes"),
    }
}

fn int(a: &Arg) -> i64 {
    match a {
        Arg::Int(n) => *n,
        Arg::Bytes(_) => panic!("expected an integer"),
    }
}

/// A fixed-size array, as every binding converts it: a wrong length is an argument error.
fn arr<const N: usize>(a: &Arg) -> Result<[u8; N], Category> {
    bytes(a).try_into().map_err(|_| Category::Argument)
}

fn some<T>(v: Option<T>) -> Result<T, Category> {
    v.ok_or(Category::Argument)
}

fn crypto<T, E>(r: Result<T, E>) -> Result<T, Category> {
    r.map_err(|_| Category::Crypto)
}

macro_rules! box_ops {
    ($m:ident, $n:literal, $op:expr, $a:expr) => {
        match $op {
            "keygen" => Ok(Out::Bytes(
                $m::SecretKey::generate().expect("rng").to_bytes().to_vec(),
            )),
            "public_key" => Ok(Out::Bytes(
                some($m::SecretKey::from_bytes(&arr::<$n>(&$a[0])?))?
                    .public_key()
                    .to_bytes()
                    .to_vec(),
            )),
            "seal" => {
                let pk = some($m::PublicKey::from_bytes(&arr::<$n>(&$a[0])?))?;
                Ok(Out::Bytes(crypto($m::seal(bytes(&$a[1]), &pk))?))
            }
            "open" => {
                let sk = some($m::SecretKey::from_bytes(&arr::<$n>(&$a[0])?))?;
                Ok(Out::Bytes(crypto($m::open(bytes(&$a[1]), &sk))?))
            }
            other => panic!("unknown op {other}"),
        }
    };
}

macro_rules! box_open_stream {
    ($m:ident, $n:literal, $a:expr) => {{
        let sk = some($m::SecretKey::from_bytes(&arr::<$n>(&$a[0])?))?;
        crypto($m::open_stream(&arr(&$a[1])?, &sk))?;
        Ok(Out::Unit)
    }};
}

macro_rules! sign_ops {
    ($m:ident, $sk:literal, $vk:literal, $digest:literal, $op:expr, $a:expr) => {{
        let signing = |a: &Arg| some($m::SigningKey::from_bytes(&arr::<$sk>(a)?));
        let verifying =
            |a: &Arg| Ok::<_, Category>($m::VerifyingKey::from_uncompressed_bytes(&arr::<$vk>(a)?));
        let sig = |a: &Arg| Ok::<_, Category>($m::Signature::from_bytes(&arr::<$vk>(a)?));
        match $op {
            "keygen" => Ok(Out::Bytes(
                $m::SigningKey::generate().expect("rng").to_bytes().to_vec(),
            )),
            "verifying_key" => Ok(Out::Bytes(
                signing(&$a[0])?
                    .verifying_key()
                    .to_uncompressed_bytes()
                    .to_vec(),
            )),
            "sign" => Ok(Out::Bytes(
                signing(&$a[0])?
                    .sign(bytes(&$a[1]))
                    .map_err(|_| Category::Argument)?
                    .to_bytes()
                    .to_vec(),
            )),
            "sign_digest" => Ok(Out::Bytes(
                signing(&$a[0])?
                    .sign_digest(&arr::<$digest>(&$a[1])?)
                    .to_bytes()
                    .to_vec(),
            )),
            "verify" => {
                let (vk, s) = (verifying(&$a[0])?, sig(&$a[2])?);
                Ok(Out::Bool(vk.verify(bytes(&$a[1]), &s)))
            }
            "verify_digest" => {
                let (vk, s) = (verifying(&$a[0])?, sig(&$a[2])?);
                Ok(Out::Bool(vk.verify_digest(&arr::<$digest>(&$a[1])?, &s)))
            }
            other => panic!("unknown op {other}"),
        }
    }};
}

fn call(op: &str, a: &[Arg]) -> Outcome {
    let (module, rest) = op.split_once('.').unwrap_or((op, ""));
    match module {
        "secretbox" => match rest {
            "keygen" => Ok(Out::Bytes(
                crypto_secretbox::SecretKey::generate()
                    .expect("rng")
                    .as_bytes()
                    .to_vec(),
            )),
            "seal" => {
                let k = crypto_secretbox::SecretKey::from_bytes(arr::<32>(&a[0])?);
                Ok(Out::Bytes(crypto(crypto_secretbox::seal(
                    &k,
                    bytes(&a[1]),
                ))?))
            }
            "open" => {
                let k = crypto_secretbox::SecretKey::from_bytes(arr::<32>(&a[0])?);
                Ok(Out::Bytes(crypto(crypto_secretbox::open(
                    &k,
                    bytes(&a[1]),
                ))?))
            }
            other => panic!("unknown op {other}"),
        },
        "box" => box_ops!(crypto_box, 32, rest, a),
        "box384" => box_ops!(crypto_box384, 48, rest, a),
        "box512" => box_ops!(crypto_box512, 64, rest, a),
        "auth" => match rest {
            "keygen" => Ok(Out::Bytes(
                crypto_auth::Key::generate()
                    .expect("rng")
                    .as_bytes()
                    .to_vec(),
            )),
            "compute" => {
                let k = crypto_auth::Key::from_bytes(arr::<32>(&a[0])?);
                Ok(Out::Bytes(crypto_auth::auth(&k, bytes(&a[1])).to_vec()))
            }
            "verify" => {
                let k = crypto_auth::Key::from_bytes(arr::<32>(&a[0])?);
                crypto(crypto_auth::verify(&k, bytes(&a[1]), &arr::<32>(&a[2])?))?;
                Ok(Out::Unit)
            }
            other => panic!("unknown op {other}"),
        },
        "generichash" => match rest {
            "hash256" => Ok(Out::Bytes(Kupyna256::digest(bytes(&a[0])).to_vec())),
            "hash384" => Ok(Out::Bytes(Kupyna384::digest(bytes(&a[0])).to_vec())),
            "hash512" => Ok(Out::Bytes(Kupyna512::digest(bytes(&a[0])).to_vec())),
            other => panic!("unknown op {other}"),
        },
        "kdf" => match rest {
            "keygen" => Ok(Out::Bytes(
                crypto_kdf::MasterKey::generate()
                    .expect("rng")
                    .as_bytes()
                    .to_vec(),
            )),
            "derive_subkey" => {
                let k = crypto_kdf::MasterKey::from_bytes(arr::<32>(&a[0])?);
                let id = u64::try_from(int(&a[1])).map_err(|_| Category::Argument)?;
                Ok(Out::Bytes(k.derive_subkey(id, &arr::<8>(&a[2])?).to_vec()))
            }
            other => panic!("unknown op {other}"),
        },
        "pwhash" => match rest {
            "verify_password" => {
                let hash = std::str::from_utf8(bytes(&a[1])).expect("utf-8 hash");
                Ok(Out::Bool(crypto_pwhash::verify_password(
                    bytes(&a[0]),
                    hash,
                )))
            }
            "derive_key" => {
                assert_eq!(int(&a[2]), 0, "only the interactive strength is used here");
                let strength = crypto_pwhash::Strength::Interactive;
                let key = crypto(crypto_pwhash::derive_key(
                    bytes(&a[0]),
                    &arr::<16>(&a[1])?,
                    strength,
                ))?;
                Ok(Out::Bytes(key.to_vec()))
            }
            other => panic!("op {other} is only in binding-layer cases"),
        },
        "key_line" => {
            let name = std::str::from_utf8(bytes(&a[0])).expect("utf-8 kind");
            let kind = key_line::KeyKind::from_name(name).ok_or(Category::Argument)?;
            match rest {
                "encode" => match key_line::encode(kind, bytes(&a[1])) {
                    Ok(line) => Ok(Out::Bytes(line.as_bytes().to_vec())),
                    Err(_) => Err(Category::Argument),
                },
                "decode" => {
                    let key = crypto(key_line::decode(kind, bytes(&a[1])))?;
                    Ok(Out::Bytes(key.as_bytes().to_vec()))
                }
                other => panic!("unknown op {other}"),
            }
        }
        "randombytes" => {
            let n = usize::try_from(int(&a[0])).map_err(|_| Category::Argument)?;
            let mut buf = vec![0u8; n];
            randombytes::randombytes_buf(&mut buf).expect("rng");
            Ok(Out::Bytes(buf))
        }
        "sign" => sign_ops!(crypto_sign, 21, 42, 32, rest, a),
        "sign257" => sign_ops!(crypto_sign257, 33, 66, 32, rest, a),
        "sign431" => sign_ops!(crypto_sign431, 54, 108, 48, rest, a),
        "stream" => match rest {
            "keygen" => Ok(Out::Bytes(
                crypto_stream::Key::generate()
                    .expect("rng")
                    .as_bytes()
                    .to_vec(),
            )),
            "encrypt" => {
                let k = crypto_stream::Key::from_bytes(arr::<32>(&a[0])?);
                Ok(Out::Bytes(crypto(crypto_stream::encrypt(
                    &k,
                    bytes(&a[1]),
                ))?))
            }
            "decrypt" => {
                let k = crypto_stream::Key::from_bytes(arr::<32>(&a[0])?);
                Ok(Out::Bytes(crypto(crypto_stream::decrypt(
                    &k,
                    bytes(&a[1]),
                ))?))
            }
            other => panic!("unknown op {other}"),
        },
        "secretstream" => match rest {
            "file_decryptor.box_open" => box_open_stream!(crypto_box, 32, a),
            "file_decryptor.box384_open" => box_open_stream!(crypto_box384, 48, a),
            "file_decryptor.box512_open" => box_open_stream!(crypto_box512, 64, a),
            "file_decryptor.passphrase_open" => {
                use crypto_pwhash::passphrase_file::{open_stream, PassphraseFileError};
                match open_stream(&arr(&a[0])?, bytes(&a[1])) {
                    Ok(_) => Ok(Out::Unit),
                    Err(PassphraseFileError::EmptyPassphrase) => Err(Category::Argument),
                    Err(_) => Err(Category::Crypto),
                }
            }
            other => panic!("op {other} is only in binding-layer cases"),
        },
        "self_test" => {
            crypto(selftest::run())?;
            Ok(Out::Unit)
        }
        other => panic!("module {other} has no core-layer cases"),
    }
}

// ---- running the cases ----

fn arg(spec: &Json, saved: &HashMap<String, Vec<u8>>) -> Arg {
    let (kind, v) = &spec.fields()[0];
    let get = |name: &str| {
        saved
            .get(name)
            .unwrap_or_else(|| panic!("no saved value {name}"))
            .clone()
    };
    match kind.as_str() {
        "hex" => Arg::Bytes(hex(v.str())),
        "fill" => {
            let p = v.arr();
            let n = usize::try_from(p[1].int()).expect("count");
            Arg::Bytes(vec![u8::try_from(p[0].int()).expect("byte"); n])
        }
        "ref" => Arg::Bytes(get(v.str())),
        "flip" => {
            let mut b = get(v.str());
            let at = spec.field("at").int();
            let idx = if at < 0 {
                b.len() - usize::try_from(-at).expect("index")
            } else {
                usize::try_from(at).expect("index")
            };
            b[idx] ^= 1;
            Arg::Bytes(b)
        }
        "append" => {
            let mut b = get(v.str());
            b.extend(hex(spec.field("hex").str()));
            Arg::Bytes(b)
        }
        "int" => Arg::Int(v.int()),
        "utf8" | "text" => Arg::Bytes(v.str().as_bytes().to_vec()),
        other => panic!("unknown argument kind {other}"),
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn category(name: &str) -> Category {
    match name {
        "argument" => Category::Argument,
        "crypto" => Category::Crypto,
        "state" => Category::State,
        other => panic!("unknown category {other}"),
    }
}

fn run_case(case: &Json) -> Result<(), String> {
    let mut saved: HashMap<String, Vec<u8>> = HashMap::new();
    for step in case.field("steps").arr() {
        let op = step.field("op").str();
        let args: Vec<Arg> = step
            .field("args")
            .arr()
            .iter()
            .map(|s| arg(s, &saved))
            .collect();
        let got = call(op, &args);
        let (kind, want) = &step.field("expect").fields()[0];
        let ok = match (kind.as_str(), &got) {
            ("ok", Ok(_)) => true,
            ("error", Err(c)) => *c == category(want.str()),
            ("returns", Ok(Out::Bool(b))) => Json::Bool(*b) == *want,
            ("equals", Ok(Out::Bytes(b))) => {
                matches!(arg(want, &saved), Arg::Bytes(w) if w == *b)
            }
            ("not_equals", Ok(Out::Bytes(b))) => {
                matches!(arg(want, &saved), Arg::Bytes(w) if w != *b)
            }
            ("length", Ok(Out::Bytes(b))) => i64::try_from(b.len()).ok() == Some(want.int()),
            _ => false,
        };
        if !ok {
            return Err(format!("step {op}: expected {kind} {want:?}, got {got:?}"));
        }
        if let (Some(name), Ok(Out::Bytes(b))) = (step.get("save"), &got) {
            saved.insert(name.str().to_owned(), b.clone());
        }
    }
    Ok(())
}

#[test]
fn every_core_layer_case_holds_for_dstu_core() {
    let doc = Parser::parse(BEHAVIOR);
    let mut failures = Vec::new();
    let mut ran = 0;
    for case in doc.field("cases").arr() {
        if case.field("layer").str() != "core" {
            continue;
        }
        ran += 1;
        if let Err(e) = run_case(case) {
            failures.push(format!("{}: {e}", case.field("name").str()));
        }
    }
    assert!(ran > 50, "only {ran} core cases ran");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn binding_layer_cases_end_in_an_argument_or_state_error() {
    let doc = Parser::parse(BEHAVIOR);
    for case in doc.field("cases").arr() {
        let layer = case.field("layer").str();
        assert!(
            layer == "core" || layer == "binding",
            "unknown layer {layer}"
        );
        if layer == "binding" {
            let last = case.field("steps").arr().last().expect("a step");
            let error = last.field("expect").get("error").map(Json::str);
            assert!(
                matches!(error, Some("argument" | "state")),
                "{}",
                case.field("name").str()
            );
        }
    }
}

/// Declared errors that no shared case can produce, with the reason. Anything else declared in
/// `operations.json` must have a case.
const NO_CASE: [(&str, &str, &str); 10] = [
    ("self_test", "crypto", "only a broken build fails it"),
    (
        "secretstream.push_state.push",
        "argument",
        "the tag argument names only the four valid tags",
    ),
    ("secretstream.encryptor.for_box", "argument", STREAM_OBJECT),
    (
        "secretstream.encryptor.for_box384",
        "argument",
        STREAM_OBJECT,
    ),
    (
        "secretstream.encryptor.for_box512",
        "argument",
        STREAM_OBJECT,
    ),
    (
        "secretstream.encryptor.for_passphrase",
        "argument",
        STREAM_OBJECT,
    ),
    (
        "secretstream.decryptor.for_box",
        "argument crypto",
        STREAM_OBJECT,
    ),
    (
        "secretstream.decryptor.for_box384",
        "argument crypto",
        STREAM_OBJECT,
    ),
    (
        "secretstream.decryptor.for_box512",
        "argument crypto",
        STREAM_OBJECT,
    ),
    (
        "secretstream.decryptor.for_passphrase",
        "argument crypto",
        STREAM_OBJECT,
    ),
];
const STREAM_OBJECT: &str =
    "takes the language's own stream object; each binding's box and passphrase stream tests";

#[test]
fn every_declared_error_has_a_case_and_every_expected_error_is_declared() {
    let ops = Parser::parse(OPERATIONS);
    let mut declared = Vec::new();
    for op in ops.field("operations").arr() {
        for e in op.field("errors").arr() {
            declared.push((op.field("id").str().to_owned(), e.str().to_owned()));
        }
    }
    let doc = Parser::parse(BEHAVIOR);
    let mut expected = Vec::new();
    for case in doc.field("cases").arr() {
        for step in case.field("steps").arr() {
            if let Some(e) = step.field("expect").get("error") {
                expected.push((step.field("op").str().to_owned(), e.str().to_owned()));
            }
        }
    }
    let excused = |op: &str, e: &str| {
        NO_CASE
            .iter()
            .any(|(o, errors, _)| *o == op && errors.split(' ').any(|x| x == e))
    };
    for d in &declared {
        assert!(
            expected.contains(d) != excused(&d.0, &d.1),
            "{d:?} needs exactly one of: a case, a line in NO_CASE"
        );
    }
    for e in &expected {
        assert!(declared.contains(e), "{e:?} is expected but not declared");
    }
    for (op, errors, _) in NO_CASE {
        for e in errors.split(' ') {
            assert!(
                declared.contains(&(op.to_owned(), e.to_owned())),
                "{op} {e}"
            );
        }
    }
}

#[test]
fn every_case_uses_known_operations_and_every_operation_is_named_in_every_binding() {
    let ops = Parser::parse(OPERATIONS);
    let mut ids = Vec::new();
    let mut per_binding: HashMap<&str, Vec<String>> = HashMap::new();
    for op in ops.field("operations").arr() {
        let id = op.field("id").str().to_owned();
        let names = op.field("names");
        for b in BINDINGS {
            let name = names
                .get(b)
                .unwrap_or_else(|| panic!("{id} has no {b} name"))
                .str();
            per_binding.entry(b).or_default().push(name.to_owned());
        }
        for e in op.field("errors").arr() {
            category(e.str());
        }
        ids.push(id);
    }
    for (b, names) in &per_binding {
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            names.len(),
            "{b} maps two operations to one name"
        );
    }
    let doc = Parser::parse(BEHAVIOR);
    for case in doc.field("cases").arr() {
        for step in case.field("steps").arr() {
            let op = step.field("op").str();
            assert!(ids.iter().any(|i| i == op), "unknown op {op}");
        }
    }
}

#[test]
fn every_spec_constant_equals_the_core_constant() {
    let core: [(&str, u64); 57] = [
        ("AUTH_KEY_BYTES", crypto_auth::KEY_BYTES as u64),
        ("AUTH_TAG_BYTES", crypto_auth::TAG_BYTES as u64),
        ("BOX_SECRET_KEY_BYTES", crypto_box::SECRET_KEY_BYTES as u64),
        ("BOX_PUBLIC_KEY_BYTES", crypto_box::PUBLIC_KEY_BYTES as u64),
        (
            "BOX_CLASSICAL_SECURITY_BITS",
            crypto_box::CLASSICAL_SECURITY_BITS as u64,
        ),
        (
            "BOX_OPEN_MIN_OVERHEAD",
            crypto_box::OPEN_MIN_OVERHEAD as u64,
        ),
        (
            "BOX_SEAL_STREAM_PREFIX_BYTES",
            crypto_box::SEAL_STREAM_PREFIX_BYTES as u64,
        ),
        (
            "BOX_OPEN_STREAM_PREFIX_BYTES",
            crypto_box::OPEN_STREAM_PREFIX_BYTES as u64,
        ),
        (
            "BOX384_SECRET_KEY_BYTES",
            crypto_box384::SECRET_KEY_BYTES as u64,
        ),
        (
            "BOX384_PUBLIC_KEY_BYTES",
            crypto_box384::PUBLIC_KEY_BYTES as u64,
        ),
        (
            "BOX384_CLASSICAL_SECURITY_BITS",
            crypto_box384::CLASSICAL_SECURITY_BITS as u64,
        ),
        (
            "BOX384_OPEN_MIN_OVERHEAD",
            crypto_box384::OPEN_MIN_OVERHEAD as u64,
        ),
        (
            "BOX384_SEAL_STREAM_PREFIX_BYTES",
            crypto_box384::SEAL_STREAM_PREFIX_BYTES as u64,
        ),
        (
            "BOX384_OPEN_STREAM_PREFIX_BYTES",
            crypto_box384::OPEN_STREAM_PREFIX_BYTES as u64,
        ),
        (
            "BOX512_SECRET_KEY_BYTES",
            crypto_box512::SECRET_KEY_BYTES as u64,
        ),
        (
            "BOX512_PUBLIC_KEY_BYTES",
            crypto_box512::PUBLIC_KEY_BYTES as u64,
        ),
        (
            "BOX512_CLASSICAL_SECURITY_BITS",
            crypto_box512::CLASSICAL_SECURITY_BITS as u64,
        ),
        (
            "BOX512_OPEN_MIN_OVERHEAD",
            crypto_box512::OPEN_MIN_OVERHEAD as u64,
        ),
        (
            "BOX512_SEAL_STREAM_PREFIX_BYTES",
            crypto_box512::SEAL_STREAM_PREFIX_BYTES as u64,
        ),
        (
            "BOX512_OPEN_STREAM_PREFIX_BYTES",
            crypto_box512::OPEN_STREAM_PREFIX_BYTES as u64,
        ),
        (
            "GENERICHASH256_BYTES",
            crypto_generichash::HASH256_BYTES as u64,
        ),
        (
            "GENERICHASH384_BYTES",
            crypto_generichash::HASH384_BYTES as u64,
        ),
        (
            "GENERICHASH512_BYTES",
            crypto_generichash::HASH512_BYTES as u64,
        ),
        ("KDF_KEY_BYTES", crypto_kdf::KEY_BYTES as u64),
        ("KDF_CONTEXT_BYTES", crypto_kdf::CONTEXT_BYTES as u64),
        ("KDF_SUBKEY_BYTES", crypto_kdf::SUBKEY_BYTES as u64),
        ("PWHASH_SALT_BYTES", crypto_pwhash::SALT_BYTES as u64),
        ("PWHASH_KEY_BYTES", crypto_pwhash::KEY_BYTES as u64),
        ("PWHASH_STR_BYTES", crypto_pwhash::STR_BYTES as u64),
        (
            "PASSPHRASE_FILE_HEADER_BYTES",
            crypto_pwhash::passphrase_file::HEADER_BYTES as u64,
        ),
        (
            "PASSPHRASE_FILE_SEAL_STREAM_PREFIX_BYTES",
            crypto_pwhash::passphrase_file::SEAL_STREAM_PREFIX_BYTES as u64,
        ),
        ("SECRETBOX_KEY_BYTES", crypto_secretbox::KEY_BYTES as u64),
        ("SECRETBOX_OVERHEAD", crypto_secretbox::OVERHEAD as u64),
        (
            "SECRETSTREAM_KEY_BYTES",
            crypto_secretstream::KEY_BYTES as u64,
        ),
        (
            "SECRETSTREAM_HEADER_BYTES",
            crypto_secretstream::HEADER_BYTES as u64,
        ),
        (
            "SECRETSTREAM_TAG_BYTES",
            crypto_secretstream::TAG_BYTES as u64,
        ),
        (
            "SECRETSTREAM_CHUNK_BYTES",
            crypto_secretstream::CHUNK_BYTES as u64,
        ),
        (
            "SECRETSTREAM_FILE_PREFIX_BYTES",
            crypto_secretstream::FILE_PREFIX_BYTES as u64,
        ),
        (
            "SECRETSTREAM_RECORD_OVERHEAD_BYTES",
            crypto_secretstream::RECORD_OVERHEAD_BYTES as u64,
        ),
        (
            "SECRETSTREAM_MAX_RECORD_BYTES",
            crypto_secretstream::MAX_RECORD_BYTES as u64,
        ),
        (
            "SIGN_PRIVATE_KEY_BYTES",
            crypto_sign::PRIVATE_KEY_BYTES as u64,
        ),
        (
            "SIGN_PUBLIC_KEY_BYTES",
            crypto_sign::PUBLIC_KEY_BYTES as u64,
        ),
        ("SIGN_SIGNATURE_BYTES", crypto_sign::SIGNATURE_BYTES as u64),
        ("SIGN_DIGEST_BYTES", crypto_sign::DIGEST_BYTES as u64),
        (
            "SIGN_CLASSICAL_SECURITY_BITS",
            crypto_sign::CLASSICAL_SECURITY_BITS as u64,
        ),
        (
            "SIGN257_PRIVATE_KEY_BYTES",
            crypto_sign257::PRIVATE_KEY_BYTES as u64,
        ),
        (
            "SIGN257_PUBLIC_KEY_BYTES",
            crypto_sign257::PUBLIC_KEY_BYTES as u64,
        ),
        (
            "SIGN257_SIGNATURE_BYTES",
            crypto_sign257::SIGNATURE_BYTES as u64,
        ),
        ("SIGN257_DIGEST_BYTES", crypto_sign257::DIGEST_BYTES as u64),
        (
            "SIGN257_CLASSICAL_SECURITY_BITS",
            crypto_sign257::CLASSICAL_SECURITY_BITS as u64,
        ),
        (
            "SIGN431_PRIVATE_KEY_BYTES",
            crypto_sign431::PRIVATE_KEY_BYTES as u64,
        ),
        (
            "SIGN431_PUBLIC_KEY_BYTES",
            crypto_sign431::PUBLIC_KEY_BYTES as u64,
        ),
        (
            "SIGN431_SIGNATURE_BYTES",
            crypto_sign431::SIGNATURE_BYTES as u64,
        ),
        ("SIGN431_DIGEST_BYTES", crypto_sign431::DIGEST_BYTES as u64),
        (
            "SIGN431_CLASSICAL_SECURITY_BITS",
            crypto_sign431::CLASSICAL_SECURITY_BITS as u64,
        ),
        ("STREAM_KEY_BYTES", crypto_stream::KEY_BYTES as u64),
        ("STREAM_OVERHEAD", crypto_stream::OVERHEAD as u64),
    ];
    let ops = Parser::parse(OPERATIONS);
    let spec = ops.field("constants").arr();
    assert_eq!(
        spec.len(),
        core.len(),
        "a constant is missing from this table or the spec"
    );
    for c in spec {
        let id = c.field("id").str();
        let value = core
            .iter()
            .find(|(name, _)| *name == id)
            .unwrap_or_else(|| panic!("{id} has no core constant"))
            .1;
        assert_eq!(
            Some(value),
            u64::try_from(c.field("value").int()).ok(),
            "{id}"
        );
    }
}
