use axum::{extract::{State,Form},Extension,response::Redirect};use rusqlite::{Connection,params};use serde::Deserialize;use crate::{Db,Err,bad,err,valid,escape,admin_settings::{self,AdminActor}};
pub fn init(c:&Connection)->rusqlite::Result<()>{c.execute_batch("CREATE TABLE IF NOT EXISTS job_requirements(id INTEGER PRIMARY KEY,job_id INTEGER NOT NULL REFERENCES jobs(id),requirement TEXT NOT NULL,category TEXT NOT NULL CHECK(category IN ('Skill','Certification','Experience','Other job-related requirement')),review_note TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(job_id,requirement));")}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
h.push_str(r#"<section id="job-requirements" class="workspace"><div class="eyebrow">RECRUITING</div><h2>Job skill requirements</h2><p>Record job-related requirements for human review. No candidate scoring, automated selection or rejection is performed.</p><form method="post" action="/job-requirement"><label>Job <select name="job_id" required><option value="">Select job</option>"#);
let mut q=c.prepare("SELECT id,title,state FROM jobs ORDER BY id DESC").map_err(err)?;
for row in q.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).map_err(err)?{let(id,title,state)=row.map_err(err)?;h.push_str(&format!("<option value='{id}'>#{id} — {} ({})</option>",escape(&title),escape(&state)));}
h.push_str(r#"</select></label><label>Requirement <input name="requirement" maxlength="300" required></label><label>Category <select name="category"><option>Skill</option><option>Certification</option><option>Experience</option><option>Other job-related requirement</option></select></label><label>Job-related justification <input name="note" maxlength="500" required></label><button>Record requirement</button></form><div class="tablewrap"><table><tr><th>Job ID</th><th>Job</th><th>Requirement</th><th>Category</th><th>Justification</th></tr>"#);
h.push_str(&crate::rows(c,"SELECT CAST(j.id AS TEXT),j.title,r.requirement,r.category,r.review_note FROM job_requirements r JOIN jobs j ON j.id=r.job_id ORDER BY j.id,r.id").map_err(err)?.join(""));h.push_str("</table></div></section>");Ok(())}
#[derive(Deserialize)]pub struct Requirement{job_id:i64,requirement:String,category:String,note:String}
pub async fn save(State(db):State<Db>,Extension(actor):Extension<AdminActor>,Form(f):Form<Requirement>)->Result<Redirect,Err>{
if f.job_id<=0||!valid(&f.requirement,300)||!valid(&f.note,500)||!matches!(f.category.as_str(),"Skill"|"Certification"|"Experience"|"Other job-related requirement"){return Err(bad())}
let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
tx.execute("INSERT INTO job_requirements(job_id,requirement,category,review_note) VALUES(?1,?2,?3,?4)",params![f.job_id,f.requirement.trim(),f.category,f.note.trim()]).map_err(|_|bad())?;let id=tx.last_insert_rowid();admin_settings::record(&tx,&actor,"Recorded job requirement",&id.to_string()).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#job-requirements"))}

#[cfg(test)]mod tests{
use super::*;
#[tokio::test]async fn validation_and_duplicate_guard(){
 let c=Connection::open_in_memory().unwrap();crate::init(&c).unwrap();crate::admin_settings::init(&c).unwrap();init(&c).unwrap();
 c.execute_batch("INSERT INTO companies(id,name,kind) VALUES(1,'Fixture','Broker');INSERT INTO jobs(id,company_id,title,state,model) VALUES(1,1,'Fixture','GA','W-2');").unwrap();
 let db=std::sync::Arc::new(std::sync::Mutex::new(c));let actor=AdminActor("admin".into());let form=|category:&str|Requirement{job_id:1,requirement:"Network troubleshooting".into(),category:category.into(),note:"Required for assigned work".into()};
 assert!(save(State(db.clone()),Extension(actor.clone()),Form(form("Unknown"))).await.is_err());
 assert!(save(State(db.clone()),Extension(actor.clone()),Form(form("Skill"))).await.is_ok());
 assert!(save(State(db.clone()),Extension(actor),Form(form("Skill"))).await.is_err());
 assert_eq!(db.lock().unwrap().query_row("SELECT count(*) FROM administration_audit",[],|r|r.get::<_,i64>(0)).unwrap(),1);
}
}
