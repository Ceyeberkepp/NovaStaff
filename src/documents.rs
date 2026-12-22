use axum::{extract::{State,Multipart,Path,Form},Extension,response::{IntoResponse,Redirect},http::{StatusCode,header,HeaderValue}};
use rusqlite::params;
use serde::Deserialize;
use sha2::{Sha256,Digest};
use crate::{Db,Err,bad,err,escape,admin_settings::{self,AdminActor}};
use aes_gcm::{Aes256Gcm,KeyInit,Nonce,aead::{Aead,Payload}};
use hmac::{Hmac,Mac};
use rand::{rngs::OsRng,RngCore};
use std::sync::OnceLock;
const MAX:usize=5*1024*1024;
static KEY:OnceLock<[u8;32]>=OnceLock::new();
fn integrity()->Err{(StatusCode::INTERNAL_SERVER_ERROR,"Document integrity check failed".into())}
fn aad(id:i64,hash:&str)->String{format!("novastaff-document-v1:{id}:{hash}")}
fn cipher(key:&[u8;32])->Aes256Gcm{Aes256Gcm::new_from_slice(key).expect("fixed key length")}
fn seal(key:&[u8;32],id:i64,hash:&str,bytes:&[u8])->Result<Vec<u8>,Err>{
 let mut nonce=[0u8;12];OsRng.fill_bytes(&mut nonce);
 let mut out=nonce.to_vec();let associated=aad(id,hash);
 out.extend(cipher(key).encrypt(Nonce::from_slice(&nonce),Payload{msg:bytes,aad:associated.as_bytes()}).map_err(|_|integrity())?);Ok(out)
}
fn open(key:&[u8;32],id:i64,hash:&str,sealed:&[u8])->Result<Vec<u8>,Err>{
 if sealed.len()<28||sealed.len()>MAX+28{return Err(integrity())}
 let associated=aad(id,hash);
 let bytes=cipher(key).decrypt(Nonce::from_slice(&sealed[..12]),Payload{msg:&sealed[12..],aad:associated.as_bytes()}).map_err(|_|integrity())?;
 if digest(&bytes)!=hash{return Err(integrity())}Ok(bytes)
}
fn key()->Result<&'static [u8;32],Err>{KEY.get().ok_or_else(integrity)}
fn derive(master:&[u8;32])->Result<[u8;32],String>{
 let mut mac=<Hmac<Sha256> as Mac>::new_from_slice(master).map_err(|_|"Document key derivation failed".to_string())?;
 mac.update(b"NovaStaff document vault key v1");
 Ok(mac.finalize().into_bytes().into())
}
fn migrate_rows(c:&mut rusqlite::Connection,derived:&[u8;32])->Result<(),String>{
 c.execute_batch("PRAGMA secure_delete=ON; CREATE TABLE IF NOT EXISTS document_sealed(document_id INTEGER PRIMARY KEY REFERENCES documents(id),ciphertext BLOB NOT NULL CHECK(length(ciphertext) BETWEEN 29 AND 5242908),plain_size INTEGER NOT NULL CHECK(plain_size BETWEEN 1 AND 5242880));").map_err(|e|e.to_string())?;
 let tx=c.transaction().map_err(|e|e.to_string())?;
 // Process one legacy document at a time to bound memory use.
 loop{
  let next=tx.query_row("SELECT d.id,d.sha256,d.content FROM documents d LEFT JOIN document_sealed s ON s.document_id=d.id WHERE s.document_id IS NULL ORDER BY d.id LIMIT 1",[],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,Vec<u8>>(2)?)));
  let(id,hash,bytes)=match next{Ok(v)=>v,Err(rusqlite::Error::QueryReturnedNoRows)=>break,Err(e)=>return Err(e.to_string())};
  if !pdf_candidate(&bytes)||digest(&bytes)!=hash{return Err(format!("Legacy document {id} failed validation"))}
  let sealed=seal(derived,id,&hash,&bytes).map_err(|(_,e)|e)?;
  tx.execute("INSERT INTO document_sealed(document_id,ciphertext,plain_size) VALUES(?1,?2,?3)",params![id,sealed,bytes.len() as i64]).map_err(|e|e.to_string())?;
  tx.execute("UPDATE documents SET content=X'00' WHERE id=?1",params![id]).map_err(|e|e.to_string())?;
 }
 {
  let mut q=tx.prepare("SELECT d.id,d.sha256,d.content,s.ciphertext,s.plain_size FROM documents d JOIN document_sealed s ON s.document_id=d.id ORDER BY d.id").map_err(|e|e.to_string())?;
  let mut rows=q.query([]).map_err(|e|e.to_string())?;
  while let Some(row)=rows.next().map_err(|e|e.to_string())?{
   let id:i64=row.get(0).map_err(|e|e.to_string())?;let hash:String=row.get(1).map_err(|e|e.to_string())?;
   let marker:Vec<u8>=row.get(2).map_err(|e|e.to_string())?;let sealed:Vec<u8>=row.get(3).map_err(|e|e.to_string())?;let size:i64=row.get(4).map_err(|e|e.to_string())?;
   let bytes=open(derived,id,&hash,&sealed).map_err(|(_,e)|e)?;
   if marker!=[0]||size!=bytes.len() as i64||!pdf_candidate(&bytes){return Err("Document vault integrity check failed".into())}
  }
 }
 tx.commit().map_err(|e|e.to_string())?;Ok(())
}
pub fn migrate(c:&mut rusqlite::Connection,master:&[u8;32])->Result<(),String>{
 let derived=derive(master)?;
 migrate_rows(c,&derived)?;
 KEY.set(derived).map_err(|_|"Document key already initialized".to_string())?;Ok(())
}
pub(crate) fn read(c:&rusqlite::Connection,id:i64,contract_only:bool)->Result<(Vec<u8>,String),Err>{
 let (sealed,hash):(Vec<u8>,String)=c.query_row("SELECT s.ciphertext,d.sha256 FROM documents d JOIN document_sealed s ON s.document_id=d.id WHERE d.id=?1 AND d.content=X'00' AND (?2=0 OR d.contract_id IS NOT NULL)",params![id,contract_only as i64],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|e|match e{rusqlite::Error::QueryReturnedNoRows=>(StatusCode::NOT_FOUND,"Document not found".into()),other=>err(other)})?;
 Ok((open(key()?,id,&hash,&sealed)?,hash))
}
pub fn init(c:&rusqlite::Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS documents(id INTEGER PRIMARY KEY,candidate_id INTEGER REFERENCES candidates(id),contract_id INTEGER REFERENCES contracts(id),title TEXT NOT NULL,filename TEXT NOT NULL,sha256 TEXT NOT NULL,content BLOB NOT NULL CHECK(length(content) BETWEEN 1 AND 5242880),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, CHECK((candidate_id IS NOT NULL)!=(contract_id IS NOT NULL))); CREATE TABLE IF NOT EXISTS signature_evidence(id INTEGER PRIMARY KEY,document_id INTEGER NOT NULL REFERENCES documents(id),signer_name TEXT NOT NULL,external_reference TEXT NOT NULL UNIQUE,document_sha256 TEXT NOT NULL,recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);")
}
fn digest(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}
fn pdf_candidate(bytes:&[u8])->bool{bytes.len()<=MAX&&bytes.starts_with(b"%PDF-")&&bytes.iter().rev().take(1024).copied().collect::<Vec<_>>().windows(5).any(|w|w==b"FOE%%")}
pub fn render(c:&rusqlite::Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="documents" class="workspace"><div class="eyebrow">DOCUMENT MANAGEMENT</div><h2>Document vault</h2><p>Administrator-only AES-256-GCM encrypted PDF content storage for candidate or contract records. Maximum 5 MB per document. Files are downloaded, not rendered inline. Document metadata remains readable in the database. Prior backups may retain unencrypted PDFs. PDF content is not malware-scanned; synthetic records only.</p><form method="post" action="/documents" enctype="multipart/form-data"><label>Record type <select name="kind"><option>Candidate</option><option>Contract</option></select></label><label>Record ID <input name="record_id" type="number" min="1" required></label><label>Title <input name="title" maxlength="200" required></label><label>PDF <input name="file" type="file" accept=".pdf,application/pdf" required></label><button>Upload PDF</button></form><div class="tablewrap"><table><thead><tr><th>ID</th><th>Linked record</th><th>Title</th><th>File</th><th>Bytes</th><th>SHA-256</th><th>Created UTC</th><th>Download</th></tr></thead><tbody>"#);
 let mut q=c.prepare("SELECT id,CASE WHEN candidate_id IS NOT NULL THEN 'Candidate #'||candidate_id ELSE 'Contract #'||contract_id END,title,filename,(SELECT plain_size FROM document_sealed WHERE document_id=documents.id),sha256,created_at FROM documents ORDER BY id DESC").map_err(err)?;
 let docs=q.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?))).map_err(err)?;
 for doc in docs{let(id,linked,title,name,size,hash,created)=doc.map_err(err)?;h.push_str(&format!("<tr><td>{id}</td><td>{}</td><td>{}</td><td>{}</td><td>{size}</td><td>{}</td><td>{}</td><td><a href='/documents/{id}'>Download</a></td></tr>",escape(&linked),escape(&title),escape(&name),escape(&hash),escape(&created)));}
 h.push_str("</tbody></table></div></section>");render_signatures(c,h)?;Ok(())
}
pub async fn upload(State(db):State<Db>,Extension(actor):Extension<AdminActor>,mut form:Multipart)->Result<Redirect,Err>{
 let(mut kind,mut record,mut title,mut file)=(None,None,None,None);
 while let Some(field)=form.next_field().await.map_err(|_|bad())?{
  match field.name().unwrap_or("") {
   "kind" if kind.is_none()=>kind=Some(field.text().await.map_err(|_|bad())?),
   "record_id" if record.is_none()=>record=Some(field.text().await.map_err(|_|bad())?.parse::<i64>().map_err(|_|bad())?),
   "title" if title.is_none()=>title=Some(field.text().await.map_err(|_|bad())?),
   "file" if file.is_none()=>{let name=field.file_name().ok_or_else(bad)?.to_owned();if name.len()>200||!name.to_ascii_lowercase().ends_with(".pdf")||name.chars().any(|c|c.is_control()||c=='/'||c=='\\'){return Err(bad())}let bytes=field.bytes().await.map_err(|_|bad())?;if !pdf_candidate(&bytes){return Err(bad())}file=Some((name,bytes));},
   _=>return Err(bad())
  }
 }
 let id=record.filter(|v|*v>0).ok_or_else(bad)?;let title=title.ok_or_else(bad)?;
 if title.trim().is_empty()||title.len()>200{return Err(bad())}
 let (candidate,contract)=match kind.as_deref(){Some("Candidate")=>(Some(id),None),Some("Contract")=>(None,Some(id)),_=>return Err(bad())};
 let(name,bytes)=file.ok_or_else(bad)?;let hash=digest(&bytes);
 let mut c=db.lock().map_err(|_|bad())?;
 let tx=c.transaction().map_err(err)?;
 tx.execute("INSERT INTO documents(candidate_id,contract_id,title,filename,sha256,content) VALUES(?1,?2,?3,?4,?5,X'00')",params![candidate,contract,title.trim(),name,hash]).map_err(|_|bad())?;
 let id=tx.last_insert_rowid();
 let sealed=seal(key()?,id,&hash,&bytes)?;
 tx.execute("INSERT INTO document_sealed(document_id,ciphertext,plain_size) VALUES(?1,?2,?3)",params![id,sealed,bytes.len() as i64]).map_err(err)?;
 admin_settings::record(&tx,&actor,"Uploaded encrypted document",&id.to_string()).map_err(err)?;tx.commit().map_err(err)?;
 Ok(Redirect::to("/#documents"))
}
pub async fn download(State(db):State<Db>,Path(id):Path<i64>)->Result<impl IntoResponse,Err>{
 let c=db.lock().map_err(|_|bad())?;
 let (bytes,_)=read(&c,id,false)?;
 let disposition=HeaderValue::from_str(&format!("attachment; filename=novastaff-document-{id}.pdf")).map_err(|_|bad())?;
 Ok(([(header::CONTENT_TYPE,HeaderValue::from_static("application/octet-stream")),(header::CONTENT_DISPOSITION,disposition),(header::CACHE_CONTROL,HeaderValue::from_static("no-store")),(header::X_CONTENT_TYPE_OPTIONS,HeaderValue::from_static("nosniff"))],bytes))
}
pub fn render_signatures(c:&rusqlite::Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="signatures" class="workspace"><div class="eyebrow">CONTRACT EXECUTION</div><h2>Signature evidence register</h2><p>Record evidence from an external electronic signature provider. NovaStaff does not sign documents, authenticate external signers or certify legal validity. Upload the externally signed PDF under the contract first.</p><form method="post" action="/signature-evidence"><label>Signed contract document ID <input name="document_id" type="number" min="1" required></label><label>Reported signer name <input name="signer_name" maxlength="200" required></label><label>External envelope or completion reference <input name="reference" maxlength="300" required></label><button>Record external signature evidence</button></form><div class="tablewrap"><table><thead><tr><th>ID</th><th>Contract</th><th>Document</th><th>Reported signer</th><th>External reference</th><th>Document SHA-256</th><th>Recorded UTC</th></tr></thead><tbody>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(s.id AS TEXT),k.title,d.title,s.signer_name,s.external_reference,s.document_sha256,s.recorded_at FROM signature_evidence s JOIN documents d ON d.id=s.document_id JOIN contracts k ON k.id=d.contract_id ORDER BY s.id DESC").map_err(err)?.join(""));
 h.push_str("</tbody></table></div></section>");Ok(())
}
#[derive(Deserialize)]pub struct SignatureEvidence{document_id:i64,signer_name:String,reference:String}
pub async fn signature_evidence(State(db):State<Db>,Form(f):Form<SignatureEvidence>)->Result<Redirect,Err>{
 if f.document_id<=0||!crate::valid(&f.signer_name,200)||!crate::valid(&f.reference,300){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 let (_,hash)=read(&c,f.document_id,true)?;
 if c.execute("INSERT INTO signature_evidence(document_id,signer_name,external_reference,document_sha256) VALUES(?1,?2,?3,?4)",params![f.document_id,f.signer_name.trim(),f.reference.trim(),hash]).map_err(|_|bad())?!=1{return Err(bad())}
 Ok(Redirect::to("/#signatures"))
}
#[cfg(test)]mod tests{use super::*;#[test]fn file_shape(){assert!(pdf_candidate(b"%PDF-1.7\n%%EOF\n"));assert!(!pdf_candidate(b"<html>"));assert!(!pdf_candidate(b"%PDF-1.7"));assert_eq!(digest(b"abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}}

#[cfg(test)]mod crypto_tests{use super::*;#[test]fn roundtrip_and_binding(){let k=[7;32];let b=b"%PDF-1.7\n%%EOF\n";let h=digest(b);let mut sealed=seal(&k,4,&h,b).unwrap();assert_eq!(open(&k,4,&h,&sealed).unwrap(),b);assert!(open(&k,5,&h,&sealed).is_err());assert!(open(&[8;32],4,&h,&sealed).is_err());sealed[15]^=1;assert!(open(&k,4,&h,&sealed).is_err());}}

#[cfg(test)]mod migration_tests{use super::*;#[test]fn migrate_legacy_and_validate_key(){
 let mut c=rusqlite::Connection::open_in_memory().unwrap();crate::init(&c).unwrap();init(&c).unwrap();
 c.execute("INSERT INTO candidates(id,name,skills) VALUES(1,'Fixture','')",[]).unwrap();
 let bytes=b"%PDF-1.7\n%%EOF\n";let hash=digest(bytes);let key=derive(&[7;32]).unwrap();
 c.execute("INSERT INTO documents(id,candidate_id,title,filename,sha256,content) VALUES(1,1,'Fixture','f.pdf',?1,?2)",params![hash,bytes.as_slice()]).unwrap();
 migrate_rows(&mut c,&key).unwrap();migrate_rows(&mut c,&key).unwrap();
 let(marker,sealed):(Vec<u8>,Vec<u8>)=c.query_row("SELECT d.content,s.ciphertext FROM documents d JOIN document_sealed s ON s.document_id=d.id",[],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
 assert_eq!(marker,vec![0]);assert_eq!(open(&key,1,&hash,&sealed).unwrap(),bytes);
 assert!(migrate_rows(&mut c,&derive(&[9;32]).unwrap()).is_err());
 c.execute("UPDATE document_sealed SET plain_size=1 WHERE document_id=1",[]).unwrap();assert!(migrate_rows(&mut c,&key).is_err());
}}
