use axum::{extract::{State,Form},response::Redirect};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid};
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS broker_imports(id INTEGER PRIMARY KEY,company_id INTEGER NOT NULL REFERENCES companies(id),external_ref TEXT NOT NULL,title TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('GA','TN','AL','FL')),model TEXT NOT NULL CHECK(model IN ('W-2','1099','C2C','Direct hire')),description TEXT NOT NULL,openings INTEGER NOT NULL CHECK(openings BETWEEN 1 AND 10000),status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending','Accepted','Declined')),review_note TEXT NOT NULL DEFAULT '',job_id INTEGER UNIQUE REFERENCES jobs(id),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,reviewed_at TEXT,UNIQUE(company_id,external_ref));")
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="broker-imports" class="workspace"><div class="eyebrow">BROKER INTEGRATIONS</div><h2>Broker requisition intake</h2><p>Record external requisitions for staff review. Intake does not publish jobs or submit candidates to a broker. Provider APIs are not connected.</p><form method="post" action="/broker-import"><label>Broker company ID <input name="company_id" type="number" min="1" required></label><label>External requisition ID <input name="reference" maxlength="200" required></label><label>Job title <input name="title" maxlength="200" required></label><label>State <select name="state"><option>GA</option><option>TN</option><option>AL</option><option>FL</option></select></label><label>Engagement model <select name="model"><option>W-2</option><option>1099</option><option>C2C</option><option>Direct hire</option></select></label><label>Description <textarea name="description" maxlength="10000" required></textarea></label><label>Openings <input name="openings" type="number" min="1" max="10000" required></label><button>Stage requisition</button></form><div class="tablewrap"><table><tr><th>ID</th><th>Broker</th><th>External reference</th><th>Title</th><th>State</th><th>Model</th><th>Openings</th><th>Description</th><th>Status</th><th>Job ID</th><th>Review note</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(i.id AS TEXT),c.name,i.external_ref,i.title,i.state,i.model,CAST(i.openings AS TEXT),i.description,i.status,COALESCE(CAST(i.job_id AS TEXT),''),i.review_note FROM broker_imports i JOIN companies c ON c.id=i.company_id ORDER BY i.id DESC").map_err(err)?.join(""));
 h.push_str(r#"</table></div><h3>Review requisition</h3><form method="post" action="/broker-import-review"><label>Intake ID <input name="id" type="number" min="1" required></label><label>Decision <select name="decision"><option>Accepted</option><option>Declined</option></select></label><label>Review note <input name="note" maxlength="500" required></label><button>Record decision</button></form><p>Acceptance creates an internal unpublished job record. Staff must separately confirm rates, classification and details before publication.</p></section>"#);Ok(())
}
#[derive(Deserialize)]pub struct Intake{company_id:i64,reference:String,title:String,state:String,model:String,description:String,openings:i64}
fn scope(state:&str,model:&str)->bool{matches!(state,"GA"|"TN"|"AL"|"FL")&&matches!(model,"W-2"|"1099"|"C2C"|"Direct hire")}
pub async fn intake(State(db):State<Db>,Form(f):Form<Intake>)->Result<Redirect,Err>{
 if f.company_id<=0||!valid(&f.reference,200)||!valid(&f.title,200)||!valid(&f.description,10000)||!scope(&f.state,&f.model)||!(1..=10000).contains(&f.openings){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 if c.execute("INSERT INTO broker_imports(company_id,external_ref,title,state,model,description,openings) SELECT id,?2,?3,?4,?5,?6,?7 FROM companies WHERE id=?1 AND kind='Broker'",params![f.company_id,f.reference.trim(),f.title.trim(),f.state,f.model,f.description.trim(),f.openings]).map_err(|_|bad())?!=1{return Err(bad())}
 Ok(Redirect::to("/#broker-imports"))
}
#[derive(Deserialize)]pub struct Review{id:i64,decision:String,note:String}
pub async fn review(State(db):State<Db>,Form(f):Form<Review>)->Result<Redirect,Err>{
 if f.id<=0||!matches!(f.decision.as_str(),"Accepted"|"Declined")||!valid(&f.note,500){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 let (company,title,state,model):(i64,String,String,String)=tx.query_row("SELECT i.company_id,i.title,i.state,i.model FROM broker_imports i JOIN companies c ON c.id=i.company_id WHERE i.id=?1 AND i.status='Pending' AND c.kind='Broker'",params![f.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(|_|bad())?;
 let job=if f.decision=="Accepted"{
 tx.execute("INSERT INTO jobs(company_id,title,state,model) VALUES(?1,?2,?3,?4)",params![company,title,state,model]).map_err(err)?;Some(tx.last_insert_rowid())
 }else{None};
 if tx.execute("UPDATE broker_imports SET status=?1,review_note=?2,job_id=?3,reviewed_at=CURRENT_TIMESTAMP WHERE id=?4 AND status='Pending'",params![f.decision,f.note.trim(),job,f.id]).map_err(err)?!=1{return Err(bad())}
 tx.commit().map_err(err)?;Ok(Redirect::to("/#broker-imports"))
}
#[cfg(test)]mod tests{use super::*;#[test]fn supported_scope(){assert!(scope("GA","W-2"));assert!(scope("FL","Direct hire"));assert!(!scope("NY","W-2"));assert!(!scope("GA","Unknown"));}}
