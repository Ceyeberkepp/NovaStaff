use hmac::{Hmac,Mac};
use aes_gcm::{Aes256Gcm,Nonce,aead::{Aead,Payload}};
use aes_gcm::KeyInit;
use sha1::Sha1;
use sha2::{Sha256,Digest};
use rand::{rngs::OsRng,RngCore};
use rusqlite::{Connection,params,OptionalExtension};
use std::time::{SystemTime,UNIX_EPOCH};
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS staff_mfa(username TEXT PRIMARY KEY REFERENCES staff_users(username), secret BLOB NOT NULL CHECK(length(secret)=20), last_step INTEGER NOT NULL DEFAULT -1); CREATE TABLE IF NOT EXISTS mfa_recovery(username TEXT NOT NULL REFERENCES staff_mfa(username) ON DELETE CASCADE, digest TEXT NOT NULL, PRIMARY KEY(username,digest)); CREATE TABLE IF NOT EXISTS mfa_reenroll(username TEXT PRIMARY KEY REFERENCES staff_users(username)); CREATE TABLE IF NOT EXISTS mfa_admin_events(id INTEGER PRIMARY KEY,username TEXT NOT NULL REFERENCES staff_users(username),action TEXT NOT NULL,reason TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);")
}
pub fn load_master()->Result<[u8;32],Box<dyn std::error::Error>>{
 let dir=std::env::var("CREDENTIALS_DIRECTORY")?;
 let key=std::fs::read(std::path::Path::new(&dir).join("mfa-key"))?;
 if key.len()!=32{return Err("Invalid MFA encryption key length".into())}
 let mut master=[0u8;32];master.copy_from_slice(&key);Ok(master)
}
fn seal(master:&[u8;32],user:&str,key:&[u8])->Option<Vec<u8>>{
 let cipher=Aes256Gcm::new_from_slice(master).ok()?;let mut nonce=[0u8;12];OsRng.try_fill_bytes(&mut nonce).ok()?;
 let encrypted=cipher.encrypt(Nonce::from_slice(&nonce),Payload{msg:key,aad:user.as_bytes()}).ok()?;
 let mut result=nonce.to_vec();result.extend(encrypted);Some(result)
}
fn open(master:&[u8;32],user:&str,sealed:&[u8])->Option<Vec<u8>>{
 if sealed.len()!=48{return None}let cipher=Aes256Gcm::new_from_slice(master).ok()?;
 let key=cipher.decrypt(Nonce::from_slice(&sealed[..12]),Payload{msg:&sealed[12..],aad:user.as_bytes()}).ok()?;
 if key.len()!=20{return None}Some(key)
}
pub fn store(c:&Connection,user:&str,key:&[u8],master:&[u8;32])->rusqlite::Result<()>{
 let sealed=seal(master,user,key).ok_or(rusqlite::Error::InvalidQuery)?;
 c.execute("INSERT INTO mfa_sealed(username,sealed) VALUES(?1,?2)",params![user,sealed])?;
 c.execute("UPDATE staff_mfa SET secret=zeroblob(20) WHERE username=?1",params![user])?;Ok(())
}
pub fn migrate(c:&mut Connection,master:&[u8;32])->rusqlite::Result<()>{
 c.execute_batch("PRAGMA secure_delete=ON; CREATE TABLE IF NOT EXISTS mfa_sealed(username TEXT PRIMARY KEY REFERENCES staff_mfa(username) ON DELETE CASCADE,sealed BLOB NOT NULL CHECK(length(sealed)=48));")?;
 let tx=c.transaction()?;
 let pending={let mut q=tx.prepare("SELECT m.username,m.secret FROM staff_mfa m LEFT JOIN mfa_sealed s ON s.username=m.username WHERE s.username IS NULL")?;let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Vec<u8>>(1)?)))?;rows.collect::<rusqlite::Result<Vec<_>>>()?};
 for(user,key)in pending{store(&tx,&user,&key,master)?;}
 {let mut q=tx.prepare("SELECT username,sealed FROM mfa_sealed")?;let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Vec<u8>>(1)?)))?;for row in rows{let(user,blob)=row?;if open(master,&user,&blob).is_none(){return Err(rusqlite::Error::InvalidQuery)}}}
 tx.commit()?;Ok(())
}
pub fn secret()->Option<[u8;20]>{let mut key=[0;20];OsRng.try_fill_bytes(&mut key).ok()?;Some(key)}
pub fn base32(key:&[u8])->String{
 let alphabet=b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";let mut out=String::new();let mut acc=0u32;let mut bits=0;
 for &byte in key{acc=(acc<<8)|u32::from(byte);bits+=8;while bits>=5{bits-=5;out.push(alphabet[((acc>>bits)&31) as usize] as char)}}
 if bits>0{out.push(alphabet[((acc<<(5-bits))&31) as usize] as char)}out
}
fn code(key:&[u8],step:u64)->Option<u32>{
 let mut mac=<Hmac<Sha1> as Mac>::new_from_slice(key).ok()?;mac.update(&step.to_be_bytes());let bytes=mac.finalize().into_bytes();let i=(bytes[19]&15) as usize;
 Some((u32::from_be_bytes(bytes[i..i+4].try_into().ok()?)&0x7fffffff)%1_000_000)
}
pub fn verify(key:&[u8],input:&str,last:i64)->Option<i64>{
 if input.len()!=6||!input.bytes().all(|b|b.is_ascii_digit()){return None}let n=input.parse::<u32>().ok()?;
 let now=SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()/30;
 [now,now.saturating_sub(1),now.saturating_add(1)].into_iter().find_map(|step|if step as i64>last&&code(key,step)==Some(n){Some(step as i64)}else{None})
}
pub fn consume(c:&Connection,user:&str,input:&str,master:&[u8;32])->rusqlite::Result<bool>{
 let row:Option<(Vec<u8>,i64)>=c.query_row("SELECT secret,last_step FROM staff_mfa WHERE username=?1",params![user],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
 let Some((marker,last))=row else{return Ok(false)};
 let sealed:Vec<u8>=c.query_row("SELECT sealed FROM mfa_sealed WHERE username=?1",params![user],|r|r.get(0))?;
 let key=open(master,user,&sealed).ok_or(rusqlite::Error::InvalidQuery)?;
 let Some(step)=verify(&key,input,last) else{
  let normalized=input.trim().to_ascii_uppercase();
  if normalized.len()!=32||!normalized.bytes().all(|b|b.is_ascii_hexdigit()){return Ok(false)}
  return Ok(c.execute("DELETE FROM mfa_recovery WHERE username=?1 AND digest=?2",params![user,recovery_digest(&normalized)])?==1)
 };
 Ok(c.execute("UPDATE staff_mfa SET last_step=?1 WHERE username=?2 AND last_step<?1 AND secret=?3",params![step,user,marker])?==1)
}
pub fn recovery_digest(code:&str)->String{format!("{:x}",Sha256::digest(code.as_bytes()))}
pub fn recovery_codes()->Option<Vec<String>>{
 let mut codes=Vec::new();for _ in 0..8{let mut key=[0u8;16];OsRng.try_fill_bytes(&mut key).ok()?;codes.push(key.iter().map(|b|format!("{b:02X}")).collect::<Vec<_>>().join(""));}Some(codes)
}
pub fn qr(user:&str,key:&str)->Option<String>{
 if !user.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'){return None}
 let uri=format!("otpauth://totp/NovaStaff:{user}?secret={key}&issuer=NovaStaff&algorithm=SHA1&digits=6&period=30");
 let code=qrcode::QrCode::new(uri.as_bytes()).ok()?;
 Some(code.render::<qrcode::render::svg::Color>().min_dimensions(220,220).build())
}
#[cfg(test)]mod tests{use super::*;#[test]fn encrypted_secret(){let master=[7u8;32];let key=[9u8;20];let blob=seal(&master,"alice",&key).unwrap();assert_eq!(open(&master,"alice",&blob),Some(key.to_vec()));assert!(open(&master,"bob",&blob).is_none());assert!(open(&[8;32],"alice",&blob).is_none());}#[test]fn rfc_vector(){assert_eq!(code(b"12345678901234567890",1),Some(287082));assert_eq!(base32(b"foo"),"MZXW6");}}
