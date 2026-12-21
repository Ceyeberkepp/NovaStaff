//! Native webhook wire signature primitives. No network transmission.
use hmac::{Hmac,Mac};
use sha2::Sha256;
use rand::{rngs::OsRng,RngCore};
type HmacSha256=Hmac<Sha256>;
const MAX_BODY:usize=65536;
const WINDOW:i64=300;
pub fn new_secret()->Result<[u8;32],rand::Error>{
 let mut secret=[0u8;32];OsRng.try_fill_bytes(&mut secret)?;Ok(secret)
}
fn mac(secret:&[u8;32],timestamp:i64,delivery_id:i64,body:&[u8])->Option<HmacSha256>{
 if timestamp<=0||delivery_id<=0||body.len()>MAX_BODY{return None}
 let mut m=HmacSha256::new_from_slice(secret).ok()?;
 m.update(b"novastaff-webhook-v1\n");
 m.update(timestamp.to_string().as_bytes());m.update(b"\n");
 m.update(delivery_id.to_string().as_bytes());m.update(b"\n");
 m.update(body);Some(m)
}
pub fn sign(secret:&[u8;32],timestamp:i64,delivery_id:i64,body:&[u8])->Option<String>{
 let bytes=mac(secret,timestamp,delivery_id,body)?.finalize().into_bytes();
 Some(format!("v1={}",bytes.iter().map(|b|format!("{b:02x}")).collect::<String>()))
}
fn decode(signature:&str)->Option<[u8;32]>{
 let hex=signature.strip_prefix("v1=")?;
 if hex.len()!=64||!hex.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return None}
 let mut bytes=[0u8;32];for(i,b)in bytes.iter_mut().enumerate(){*b=u8::from_str_radix(&hex[i*2..i*2+2],16).ok()?;}Some(bytes)
}
/// Caller must additionally persist delivery IDs to prevent replay within the timestamp window.
pub fn verify(secret:&[u8;32],now:i64,timestamp:i64,delivery_id:i64,body:&[u8],signature:&str)->bool{
 if now<=0||timestamp<=0||now.abs_diff(timestamp)>WINDOW as u64{return false}
 match(mac(secret,timestamp,delivery_id,body),decode(signature)){(Some(m),Some(expected))=>m.verify_slice(&expected).is_ok(),_=>false}
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn tampering_and_window(){let key=[7;32];let ts=1_800_000_000;let id=42;let body=b"{\"event\":\"job.created\"}";let s=sign(&key,ts,id,body).unwrap();
 assert!(verify(&key,ts+300,ts,id,body,&s));assert!(!verify(&key,ts+301,ts,id,body,&s));assert!(!verify(&key,ts-301,ts,id,body,&s));assert!(!verify(&key,ts,ts,43,body,&s));assert!(!verify(&key,ts,ts,id,b"changed",&s));assert!(!verify(&[8;32],ts,ts,id,body,&s));assert!(!verify(&key,ts,ts,id,body,"v1=bad"));assert!(sign(&key,ts,id,&vec![0;MAX_BODY+1]).is_none());}
 #[test]fn canonical_signature(){let key=[7;32];let sig=sign(&key,1800000000,42,b"{}").unwrap();assert_eq!(sig.len(),67);assert!(sig.starts_with("v1="));assert!(verify(&key,1800000000,1800000000,42,b"{}",&sig));}
}
