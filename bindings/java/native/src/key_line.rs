//! `dstu_core::key_line` wrapper (T-348): keys as the lines of text `uacrypt` keeps in its files.

use crate::util::{guard, Failure, IntoCrypto};
use dstu_core::key_line::{decode, encode, KeyKind};
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::jbyteArray;
use jni::JNIEnv;
use std::ptr;

fn kind_from_name(env: &mut JNIEnv, name: &JString) -> Result<KeyKind, Failure> {
    let name: String = env.get_string(name).expect("get kind").into();
    KeyKind::from_name(&name).ok_or_else(|| {
        Failure::Misuse("unknown key kind, expected e.g. \"box384-public\"".to_string())
    })
}

/// `KeyLine.encode`.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_KeyLine_encode<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    kind: JString<'local>,
    key: JByteArray<'local>,
) -> jbyteArray {
    guard(&mut env, ptr::null_mut(), |env| {
        let key = env.convert_byte_array(&key).expect("convert key");
        let kind = kind_from_name(env, &kind)?;
        let line = encode(kind, &key).map_err(|e| Failure::Misuse(e.to_string()))?;
        Ok(env
            .byte_array_from_slice(line.as_bytes())
            .expect("byte_array_from_slice")
            .into_raw())
    })
}

/// `KeyLine.decode`.
#[no_mangle]
pub extern "system" fn Java_ua_dstucrypto_dstucore_KeyLine_decode<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    expected_kind: JString<'local>,
    line: JByteArray<'local>,
) -> jbyteArray {
    guard(&mut env, ptr::null_mut(), |env| {
        let line = env.convert_byte_array(&line).expect("convert line");
        let kind = kind_from_name(env, &expected_kind)?;
        let key = decode(kind, &line).crypto()?;
        Ok(env
            .byte_array_from_slice(key.as_bytes())
            .expect("byte_array_from_slice")
            .into_raw())
    })
}
