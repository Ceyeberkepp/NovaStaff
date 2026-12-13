use axum::{extract::{State,Multipart,Path},response::{IntoResponse,Redirect},http::{StatusCode,header,HeaderValue}};
use rusqlite::params;
use sha2::{Sha256,Digest};
use crate::{Db,Err,bad,err,escape};
const MAX:usize=5*1024*1024;
pub fn init(c:&rusqlite::Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS documents(id INTEGER PRIMARY KEY,candidate_id INTEGER REFERENCES candidates(id),contract_id INTEGER REFERENCES contracts(id),title TEXT NOT NULL,filename TEXT NOT NULL,sha256 TEXT NOT NULL,content BLOB NOT NULL CHECK(length(content) BETWEEN 1 AND 5242880),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, CHECK((candidate_id IS NOT NULL)!=(contract_id IS NOT NULL)));")
}
fn digest(bytes:&[u8])->String{format!("{:x}",Sha256::digest(bytes))}
fn pdf_candidate(bytes:&[u8])->bool{bytes.len()<=MAX&&bytes.starts_with(b"%PDF-")&&bytes.iter().rev().take(1024).copied().collect::<Vec<_>>().windows(5).any(|w|w==b"FOE%%")}
pub fn render(c:&rusqlite::Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="documents" class="workspace"><div class="eyebrow">DOCUMENT MANAGEMENT</div><h2>Document vault</h2><p>Administrator-only PDF storage for candidate or contract records. Maximum 5 MB per document. Files are downloaded, not rendered inline. PDF content is not malware-scanned; synthetic records only.</p><form method="post" action="/documents" enctype="multipart/form-data"><label>Record type <select name="kind"><option>Candidate</option><option>Contract</option></select></label><label>Record ID <input name="record_id" type="number" min="1" required></label><label>Title <input name="title" maxlength="200" required></label><label>PDF <input name="file" type="file" accept=".pdf,application/pdf" required></label><button>Upload PDF</button></form><div class="tablewrap"><table><thead><tr><th>ID</th><th>Linked record</th><th>Title</th><th>File</th><th>Bytes</th><th>SHA-256</th><th>Created UTC</th><th>Download</th></tr></thead><tbody>"#);
 let mut q=c.prepare("SELECT id,CASE WHEN candidate_id IS NOT NULL THEN 'Candidate #'||candidate_id ELSE 'Contract #'||contract_id END,title,filename,length(content),sha256,created_at FROM documents ORDER BY id DESC").map_err(err)?;
 let docs=q.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?))).map_err(err)?;
 for doc in docs{let(id,linked,title,name,size,hash,created)=doc.map_err(err)?;h.push_str(&format!("<tr><td>{id}</td><td>{}</td><td>{}</td><td>{}</td><td>{size}</td><td>{}</td><td>{}</td><td><a href='/documents/{id}'>Download</a></td></tr>",escape(&linked),escape(&title),escape(&name),escape(&hash),escape(&created)));}
 h.push_str("</tbody></table></div></section>");Ok(())
}
pub async fn upload(State(db):State<Db>,mut form:Multipart)->Result<Redirect,Err>{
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
 let c=db.lock().map_err(|_|bad())?;
 c.execute("INSERT INTO documents(candidate_id,contract_id,title,filename,sha256,content) VALUES(?1,?2,?3,?4,?5,?6)",params![candidate,contract,title.trim(),name,hash,bytes.as_ref()]).map_err(|_|bad())?;
 Ok(Redirect::to("/#documents"))
}
pub async fn download(State(db):State<Db>,Path(id):Path<i64>)->Result<impl IntoResponse,Err>{
 let c=db.lock().map_err(|_|bad())?;
 let (bytes,hash):(Vec<u8>,String)=c.query_row("SELECT content,sha256 FROM documents WHERE id=?1",params![id],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|e|match e{rusqlite::Error::QueryReturnedNoRows=>(StatusCode::NOT_FOUND,"Document not found".into()),other=>err(other)})?;
 if digest(&bytes)!=hash{return Err((StatusCode::INTERNAL_SERVER_ERROR,"Document integrity check failed".into()))}
 let disposition=HeaderValue::from_str(&format!("attachment; filename=novastaff-document-{id}.pdf")).map_err(|_|bad())?;
 Ok(([(header::CONTENT_TYPE,HeaderValue::from_static("application/octet-stream")),(header::CONTENT_DISPOSITION,disposition)],bytes))
}
#[cfg(test)]mod tests{use super::*;#[test]fn file_shape(){assert!(pdf_candidate(b"%PDF-1.7\n%%EOF\n"));assert!(!pdf_candidate(b"<html>"));assert!(!pdf_candidate(b"%PDF-1.7"));assert_eq!(digest(b"abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");}}
