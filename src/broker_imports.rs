use axum::{extract::{State,Form},Extension,response::Redirect};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid,escape,admin_settings::{self,AdminActor}};
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS broker_imports(id INTEGER PRIMARY KEY,company_id INTEGER NOT NULL REFERENCES companies(id),external_ref TEXT NOT NULL,title TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('GA','TN','AL','FL')),model TEXT NOT NULL CHECK(model IN ('W-2','1099','C2C','Direct hire')),description TEXT NOT NULL,openings INTEGER NOT NULL CHECK(openings BETWEEN 1 AND 10000),status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending','Accepted','Declined')),review_note TEXT NOT NULL DEFAULT '',job_id INTEGER UNIQUE REFERENCES jobs(id),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,reviewed_at TEXT,UNIQUE(company_id,external_ref)); CREATE TRIGGER IF NOT EXISTS broker_manual_reference_guard BEFORE INSERT ON broker_imports WHEN EXISTS(SELECT 1 FROM broker_api_requests WHERE company_id=NEW.company_id AND external_ref=NEW.external_ref) BEGIN SELECT RAISE(ABORT,'Reference already exists in broker API'); END; CREATE TRIGGER IF NOT EXISTS broker_api_manual_reference_guard BEFORE INSERT ON broker_api_requests WHEN EXISTS(SELECT 1 FROM broker_imports WHERE company_id=NEW.company_id AND external_ref=NEW.external_ref) BEGIN SELECT RAISE(ABORT,'Reference already exists in manual intake'); END;")
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="broker-imports" class="workspace"><div class="eyebrow">BROKER INTEGRATIONS</div><h2>Broker requisition intake</h2><p>Record external requisitions for staff review. Intake does not publish jobs or submit candidates to a broker. This screen is for manually received requests; native API and portal intake are separate.</p><form method="post" action="/broker-import"><label>Broker <select name="company_id" required><option value="">Select broker</option>"#);
 let mut q=c.prepare("SELECT id,name FROM companies WHERE kind='Broker' ORDER BY name,id").map_err(err)?;
 for row in q.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?))).map_err(err)?{let(id,name)=row.map_err(err)?;h.push_str(&format!("<option value='{id}'>{}</option>",escape(&name)));}
 h.push_str(r#"</select></label><label>External requisition ID <input name="reference" maxlength="200" required></label><label>Job title <input name="title" maxlength="200" required></label><label>State <select name="state"><option>GA</option><option>TN</option><option>AL</option><option>FL</option></select></label><label>Engagement model <select name="model"><option>W-2</option><option>1099</option><option>C2C</option><option>Direct hire</option></select></label><label>Description <textarea name="description" maxlength="10000" required></textarea></label><label>Openings <input name="openings" type="number" min="1" max="10000" required></label><button>Stage requisition</button></form><div class="tablewrap"><table><tr><th>ID</th><th>Broker</th><th>External reference</th><th>Title</th><th>State</th><th>Model</th><th>Openings</th><th>Description</th><th>Status</th><th>Job ID</th><th>Review note</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(i.id AS TEXT),c.name,i.external_ref,i.title,i.state,i.model,CAST(i.openings AS TEXT),i.description,i.status,COALESCE(CAST(i.job_id AS TEXT),''),i.review_note FROM broker_imports i JOIN companies c ON c.id=i.company_id ORDER BY i.id DESC").map_err(err)?.join(""));
 h.push_str(r#"</table></div><h3>Review requisition</h3><form method="post" action="/broker-import-review"><label>Intake ID <input name="id" type="number" min="1" required></label><label>Decision <select name="decision"><option>Accepted</option><option>Declined</option></select></label><label>Review note <input name="note" maxlength="500" required></label><button>Record decision</button></form><p>Acceptance creates an internal unpublished job record. Staff must separately confirm rates, classification and details before publication.</p></section>"#);Ok(())
}
#[derive(Deserialize)]pub struct Intake{company_id:i64,reference:String,title:String,state:String,model:String,description:String,openings:i64}
fn scope(state:&str,model:&str)->bool{matches!(state,"GA"|"TN"|"AL"|"FL")&&matches!(model,"W-2"|"1099"|"C2C"|"Direct hire")}
pub async fn intake(State(db):State<Db>,Extension(actor):Extension<AdminActor>,Form(f):Form<Intake>)->Result<Redirect,Err>{
 if f.company_id<=0||!valid(&f.reference,200)||!valid(&f.title,200)||!valid(&f.description,10000)||!scope(&f.state,&f.model)||!(1..=10000).contains(&f.openings){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 if tx.execute("INSERT INTO broker_imports(company_id,external_ref,title,state,model,description,openings) SELECT id,?2,?3,?4,?5,?6,?7 FROM companies WHERE id=?1 AND kind='Broker'",params![f.company_id,f.reference.trim(),f.title.trim(),f.state,f.model,f.description.trim(),f.openings]).map_err(|_|bad())?!=1{return Err(bad())}
 let id=tx.last_insert_rowid();admin_settings::record(&tx,&actor,"Staged broker requisition",&id.to_string()).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#broker-imports"))
}
#[derive(Deserialize)]pub struct Review{id:i64,decision:String,note:String}
pub async fn review(State(db):State<Db>,Extension(actor):Extension<AdminActor>,Form(f):Form<Review>)->Result<Redirect,Err>{
 if f.id<=0||!matches!(f.decision.as_str(),"Accepted"|"Declined")||!valid(&f.note,500){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 let (company,title,state,model):(i64,String,String,String)=tx.query_row("SELECT i.company_id,i.title,i.state,i.model FROM broker_imports i JOIN companies c ON c.id=i.company_id WHERE i.id=?1 AND i.status='Pending' AND c.kind='Broker'",params![f.id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).map_err(|_|bad())?;
 let job=if f.decision=="Accepted"{
 tx.execute("INSERT INTO jobs(company_id,title,state,model) VALUES(?1,?2,?3,?4)",params![company,title,state,model]).map_err(err)?;Some(tx.last_insert_rowid())
 }else{None};
 if tx.execute("UPDATE broker_imports SET status=?1,review_note=?2,job_id=?3,reviewed_at=CURRENT_TIMESTAMP WHERE id=?4 AND status='Pending'",params![f.decision,f.note.trim(),job,f.id]).map_err(err)?!=1{return Err(bad())}
 admin_settings::record(&tx,&actor,"Reviewed broker requisition",&f.id.to_string()).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#broker-imports"))
}
#[cfg(test)]mod tests{use super::*;#[test]fn supported_scope(){assert!(scope("GA","W-2"));assert!(scope("FL","Direct hire"));assert!(!scope("NY","W-2"));assert!(!scope("GA","Unknown"));}}

#[cfg(test)]mod lifecycle_tests{
use super::*;
#[tokio::test]async fn staged_review_is_atomic_and_deduplicated(){
 let c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();crate::admin_settings::init(&c).unwrap();crate::broker_api::init(&c).unwrap();init(&c).unwrap();
 c.execute("INSERT INTO companies(id,name,kind) VALUES(1,'Fixture','Broker')",[]).unwrap();
 let db=std::sync::Arc::new(std::sync::Mutex::new(c));let actor=AdminActor("admin".into());
 let request=||Intake{company_id:1,reference:"ref-1".into(),title:"Technician".into(),state:"GA".into(),model:"W-2".into(),description:"Recorded request".into(),openings:2};
 assert!(intake(State(db.clone()),Extension(actor.clone()),Form(request())).await.is_ok());
 assert!(intake(State(db.clone()),Extension(actor.clone()),Form(request())).await.is_err());
 assert_eq!(db.lock().unwrap().query_row("SELECT count(*) FROM jobs",[],|r|r.get::<_,i64>(0)).unwrap(),0);
 let decision=||Review{id:1,decision:"Accepted".into(),note:"Reviewed".into()};
 assert!(review(State(db.clone()),Extension(actor.clone()),Form(decision())).await.is_ok());
 assert!(review(State(db.clone()),Extension(actor),Form(decision())).await.is_err());
 let c=db.lock().unwrap();assert_eq!(c.query_row("SELECT count(*) FROM jobs",[],|r|r.get::<_,i64>(0)).unwrap(),1);
 assert_eq!(c.query_row("SELECT count(*) FROM administration_audit",[],|r|r.get::<_,i64>(0)).unwrap(),2);
 c.execute("INSERT INTO broker_api_keys(id,company_id,label,digest,scope,issued_at,expires_at) VALUES(1,1,'fixture',zeroblob(32),'requests:write',1,2)",[]).unwrap();
 assert!(c.execute("INSERT INTO broker_api_requests(company_id,key_id,external_ref,title,state,model,openings,description) VALUES(1,1,'ref-1','Fixture','GA','W-2',1,'Fixture')",[]).is_err());
 c.execute("INSERT INTO broker_api_requests(company_id,key_id,external_ref,title,state,model,openings,description) VALUES(1,1,'ref-2','Fixture','GA','W-2',1,'Fixture')",[]).unwrap();
 assert!(c.execute("INSERT INTO broker_imports(company_id,external_ref,title,state,model,description,openings) VALUES(1,'ref-2','Fixture','GA','W-2','Fixture',1)",[]).is_err());
}
}
