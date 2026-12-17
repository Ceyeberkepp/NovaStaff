use axum::{extract::{State,Form},response::Redirect};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid};
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS signature_requests(id INTEGER PRIMARY KEY,contract_id INTEGER NOT NULL REFERENCES contracts(id),provider TEXT NOT NULL,external_ref TEXT NOT NULL,signer_label TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Prepared' CHECK(status IN ('Prepared','Sent externally','Evidence recorded','Cancelled')),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(provider,external_ref)); CREATE TABLE IF NOT EXISTS signature_request_events(id INTEGER PRIMARY KEY,request_id INTEGER NOT NULL REFERENCES signature_requests(id),status TEXT NOT NULL,note TEXT NOT NULL,evidence_id INTEGER UNIQUE REFERENCES signature_evidence(id),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);")
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="signature-requests" class="workspace"><div class="eyebrow">CONTRACT MANAGEMENT</div><h2>Electronic signature requests</h2><p>Track requests prepared or sent using an external signing provider. NovaStaff does not send envelopes, verify signer identity or execute contracts. Completion requires linked external signature evidence.</p><form method="post" action="/signature-request"><label>Contract ID <input type="number" min="1" name="contract_id" required></label><label>Provider <input name="provider" maxlength="100" required></label><label>External envelope reference <input name="reference" maxlength="300" required></label><label>Signer label <input name="signer" maxlength="200" required></label><button>Prepare request record</button></form><div class="tablewrap"><table><tr><th>ID</th><th>Contract</th><th>Provider</th><th>Envelope</th><th>Signer</th><th>Status</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(r.id AS TEXT),k.title,r.provider,r.external_ref,r.signer_label,r.status FROM signature_requests r JOIN contracts k ON k.id=r.contract_id ORDER BY r.id DESC").map_err(err)?.join(""));
 h.push_str(r#"</table></div><h3>Record external action</h3><form method="post" action="/signature-request-review"><label>Request ID <input name="id" type="number" min="1" required></label><label>Action <select name="status"><option>Sent externally</option><option>Evidence recorded</option><option>Cancelled</option></select></label><label>Signature evidence ID (completion only) <input name="evidence_id" type="number" min="1"></label><label>Review note <input name="note" maxlength="500" required></label><button>Record action</button></form><h3>Request history</h3><div class="tablewrap"><table><tr><th>Request</th><th>Status</th><th>Note</th><th>Evidence</th><th>Recorded UTC</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(request_id AS TEXT),status,note,COALESCE(CAST(evidence_id AS TEXT),''),created_at FROM signature_request_events ORDER BY id DESC LIMIT 100").map_err(err)?.join(""));
 h.push_str("</table></div></section>");Ok(())
}
#[derive(Deserialize)]pub struct Request{contract_id:i64,provider:String,reference:String,signer:String}
pub async fn create(State(db):State<Db>,Form(f):Form<Request>)->Result<Redirect,Err>{
 if f.contract_id<=0||!valid(&f.provider,100)||!valid(&f.reference,300)||!valid(&f.signer,200){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 if tx.execute("INSERT INTO signature_requests(contract_id,provider,external_ref,signer_label) SELECT id,?2,?3,?4 FROM contracts WHERE id=?1 AND status IN ('Draft','Under review')",params![f.contract_id,f.provider.trim(),f.reference.trim(),f.signer.trim()]).map_err(|_|bad())?!=1{return Err(bad())}
 let id=tx.last_insert_rowid();
 tx.execute("INSERT INTO signature_request_events(request_id,status,note) VALUES(?1,'Prepared','External request record prepared')",params![id]).map_err(err)?;
 tx.commit().map_err(err)?;Ok(Redirect::to("/#signature-requests"))
}
fn transition(from:&str,to:&str)->bool{matches!((from,to),("Prepared","Sent externally")|("Prepared","Cancelled")|("Sent externally","Evidence recorded")|("Sent externally","Cancelled"))}
#[derive(Deserialize)]pub struct Review{id:i64,status:String,#[serde(default)]evidence_id:String,note:String}
pub async fn review(State(db):State<Db>,Form(f):Form<Review>)->Result<Redirect,Err>{
 if f.id<=0||!valid(&f.note,500){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 let(current,contract,reference):(String,i64,String)=tx.query_row("SELECT status,contract_id,external_ref FROM signature_requests WHERE id=?1",params![f.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_|bad())?;
 if !transition(&current,&f.status){return Err(bad())}
 let evidence=if f.status=="Evidence recorded"{
 let id=f.evidence_id.parse::<i64>().map_err(|_|bad())?;
 let found:i64=tx.query_row("SELECT COUNT(*) FROM signature_evidence e JOIN documents d ON d.id=e.document_id WHERE e.id=?1 AND d.contract_id=?2 AND e.external_reference=?3 AND e.document_sha256=d.sha256",params![id,contract,reference],|r|r.get(0)).map_err(err)?;
 if found!=1{return Err(bad())}Some(id)
 }else{if !f.evidence_id.trim().is_empty(){return Err(bad())}None};
 tx.execute("INSERT INTO signature_request_events(request_id,status,note,evidence_id) VALUES(?1,?2,?3,?4)",params![f.id,f.status,f.note.trim(),evidence]).map_err(|_|bad())?;
 tx.execute("UPDATE signature_requests SET status=?1 WHERE id=?2",params![f.status,f.id]).map_err(err)?;
 tx.commit().map_err(err)?;Ok(Redirect::to("/#signature-requests"))
}
#[cfg(test)]mod tests{use super::*;#[test]fn transitions(){assert!(transition("Prepared","Sent externally"));assert!(transition("Sent externally","Evidence recorded"));assert!(!transition("Prepared","Evidence recorded"));assert!(!transition("Cancelled","Sent externally"));assert!(!transition("Evidence recorded","Cancelled"));}}
