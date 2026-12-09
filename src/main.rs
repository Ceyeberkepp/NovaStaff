use axum::{extract::{State,Form},response::{Html,Redirect,IntoResponse},routing::{get,post},Router,http::StatusCode};
use rusqlite::{Connection,params};
use serde::Deserialize;
use std::sync::{Arc,Mutex};
type Db=Arc<Mutex<Connection>>;
type Err=(StatusCode,String);
fn err(_:rusqlite::Error)->Err{(StatusCode::INTERNAL_SERVER_ERROR,"Database operation failed".into())}
fn escape(s:&str)->String{s.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;").replace('"',"&quot;").replace('\'',"&#39;")}
fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("PRAGMA foreign_keys=ON;
 CREATE TABLE IF NOT EXISTS companies(id INTEGER PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('Broker','Direct client')));
 CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY,company_id INTEGER NOT NULL REFERENCES companies(id),title TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('GA','TN','AL','FL')),model TEXT NOT NULL CHECK(model IN ('W-2','1099','C2C','Direct hire')));
 CREATE TABLE IF NOT EXISTS candidates(id INTEGER PRIMARY KEY,name TEXT NOT NULL,skills TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS submissions(id INTEGER PRIMARY KEY,job_id INTEGER NOT NULL REFERENCES jobs(id),candidate_id INTEGER NOT NULL REFERENCES candidates(id),stage TEXT NOT NULL DEFAULT 'Submitted' CHECK(stage IN ('Submitted','Interview','Selected','Rejected')),UNIQUE(job_id,candidate_id));
 CREATE TABLE IF NOT EXISTS placements(id INTEGER PRIMARY KEY,submission_id INTEGER NOT NULL UNIQUE REFERENCES submissions(id),status TEXT NOT NULL DEFAULT 'Pending compliance review' CHECK(status IN ('Pending compliance review')));")
}
fn rows(c:&Connection,sql:&str)->rusqlite::Result<Vec<String>>{
 let mut st=c.prepare(sql)?;
 let n=st.column_count();
 let out=st.query_map([],|r|{let mut x=String::from("<tr>");for i in 0..n{let v:String=r.get(i)?;x.push_str(&format!("<td>{}</td>",escape(&v)));}x.push_str("</tr>");Ok(x)})?.collect();out
}
async fn home(State(db):State<Db>)->Result<Html<String>,Err>{
 let c=db.lock().map_err(|_|(StatusCode::INTERNAL_SERVER_ERROR,"Unavailable".into()))?;
 let mut h=String::from(r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>NovaStaff</title><style>body{font:16px system-ui;background:#f4f6fa;color:#16283e;margin:0}header{background:#102c46;color:white;padding:24px}main{max-width:1100px;margin:auto;padding:24px}section{background:white;padding:20px;margin-bottom:20px;border:1px solid #dce3eb;border-radius:12px}input,select,button{padding:10px;margin:4px;border:1px solid #bbc9d6;border-radius:6px}button{background:#153e60;color:white}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid #e4e8ef}h2{font-size:20px}</style><header><h1>NovaStaff</h1>Workforce operations • GA · TN · AL · FL</header><main><p>Local development prototype — synthetic records only. No live payroll or compliance approval.</p>"#);
 for (title,form,headers,query) in [
 ("Companies",r#"<form method="post" action="/companies"><input name="name" required maxlength="200" placeholder="Company name"><select name="kind"><option>Broker</option><option>Direct client</option></select><button>Add company</button></form>"#,"<th>ID</th><th>Name</th><th>Type</th>","SELECT CAST(id AS TEXT),name,kind FROM companies ORDER BY id DESC"),
 ("Requisitions",r#"<form method="post" action="/jobs"><input name="company_id" type="number" min="1" required placeholder="Company ID"><input name="title" required maxlength="200" placeholder="Job title"><select name="state"><option>GA</option><option>TN</option><option>AL</option><option>FL</option></select><select name="model"><option>W-2</option><option>1099</option><option>C2C</option><option>Direct hire</option></select><button>Add job</button></form>"#,"<th>ID</th><th>Company</th><th>Job</th><th>State</th><th>Model</th>","SELECT CAST(j.id AS TEXT),c.name,j.title,j.state,j.model FROM jobs j JOIN companies c ON c.id=j.company_id ORDER BY j.id DESC"),
 ("Candidates",r#"<form method="post" action="/candidates"><input name="name" required maxlength="200" placeholder="Synthetic candidate name"><input name="skills" maxlength="1000" placeholder="Skills"><button>Add candidate</button></form>"#,"<th>ID</th><th>Name</th><th>Skills</th>","SELECT CAST(id AS TEXT),name,skills FROM candidates ORDER BY id DESC"),
 ("Submissions",r#"<form method="post" action="/submissions"><input type="number" min="1" name="job_id" required placeholder="Job ID"><input type="number" min="1" name="candidate_id" required placeholder="Candidate ID"><button>Submit candidate</button></form><form method="post" action="/stage"><input type="number" min="1" name="id" required placeholder="Submission ID"><select name="stage"><option>Interview</option><option>Selected</option><option>Rejected</option></select><button>Update stage</button></form>"#,"<th>ID</th><th>Job</th><th>Candidate</th><th>Stage</th>","SELECT CAST(s.id AS TEXT),j.title,c.name,s.stage FROM submissions s JOIN jobs j ON j.id=s.job_id JOIN candidates c ON c.id=s.candidate_id ORDER BY s.id DESC"),
 ("Placements",r#"<form method="post" action="/placements"><input type="number" min="1" name="id" required placeholder="Selected submission ID"><button>Request placement review</button></form>"#,"<th>ID</th><th>Submission</th><th>Status</th>","SELECT CAST(id AS TEXT),CAST(submission_id AS TEXT),status FROM placements ORDER BY id DESC")
 ]{h.push_str(&format!("<section><h2>{title}</h2>{form}<table><thead><tr>{headers}</tr></thead><tbody>{}</tbody></table></section>",rows(&c,query).map_err(err)?.join("")));}
 h.push_str("</main></html>");Ok(Html(h))
}
#[derive(Deserialize)]struct Company{name:String,kind:String}
#[derive(Deserialize)]struct Job{company_id:i64,title:String,state:String,model:String}
#[derive(Deserialize)]struct Candidate{name:String,skills:String}
#[derive(Deserialize)]struct Submission{job_id:i64,candidate_id:i64}
#[derive(Deserialize)]struct Stage{id:i64,stage:String}
#[derive(Deserialize)]struct Id{id:i64}
fn valid(s:&str,max:usize)->bool{!s.trim().is_empty()&&s.len()<=max}
fn bad()->Err{(StatusCode::BAD_REQUEST,"Invalid or conflicting record".into())}
fn change(db:Db,sql:&str,p:impl rusqlite::Params)->Result<Redirect,Err>{
 let c=db.lock().map_err(|_|(StatusCode::INTERNAL_SERVER_ERROR,"Unavailable".into()))?;
 if c.execute(sql,p).map_err(|_|bad())?!=1{return Err(bad());}Ok(Redirect::to("/"))
}
async fn company(State(db):State<Db>,Form(f):Form<Company>)->Result<Redirect,Err>{if !valid(&f.name,200){return Err(bad())}change(db,"INSERT INTO companies(name,kind) VALUES (?1,?2)",params![f.name.trim(),f.kind])}
async fn job(State(db):State<Db>,Form(f):Form<Job>)->Result<Redirect,Err>{if !valid(&f.title,200){return Err(bad())}change(db,"INSERT INTO jobs(company_id,title,state,model) VALUES (?1,?2,?3,?4)",params![f.company_id,f.title.trim(),f.state,f.model])}
async fn candidate(State(db):State<Db>,Form(f):Form<Candidate>)->Result<Redirect,Err>{if !valid(&f.name,200)||f.skills.len()>1000{return Err(bad())}change(db,"INSERT INTO candidates(name,skills) VALUES (?1,?2)",params![f.name.trim(),f.skills])}
async fn submission(State(db):State<Db>,Form(f):Form<Submission>)->Result<Redirect,Err>{change(db,"INSERT INTO submissions(job_id,candidate_id) VALUES (?1,?2)",params![f.job_id,f.candidate_id])}
async fn stage(State(db):State<Db>,Form(f):Form<Stage>)->Result<Redirect,Err>{change(db,"UPDATE submissions SET stage=?1 WHERE id=?2 AND NOT EXISTS(SELECT 1 FROM placements WHERE submission_id=?2)",params![f.stage,f.id])}
async fn placement(State(db):State<Db>,Form(f):Form<Id>)->Result<Redirect,Err>{change(db,"INSERT INTO placements(submission_id) SELECT id FROM submissions WHERE id=?1 AND stage='Selected'",params![f.id])}
#[tokio::main]async fn main()->Result<(),Box<dyn std::error::Error>>{
 let c=Connection::open("novastaff.db")?;init(&c)?;
 let app=Router::new().route("/",get(home)).route("/companies",post(company)).route("/jobs",post(job)).route("/candidates",post(candidate)).route("/submissions",post(submission)).route("/stage",post(stage)).route("/placements",post(placement)).with_state(Arc::new(Mutex::new(c)));
 let listener=tokio::net::TcpListener::bind("127.0.0.1:8080").await?;println!("NovaStaff development only: http://127.0.0.1:8080");axum::serve(listener,app).await?;Ok(())
}
#[cfg(test)]mod tests{use super::*;#[test]fn schema_guards(){let c=Connection::open_in_memory().unwrap();init(&c).unwrap();assert!(c.execute("INSERT INTO jobs(company_id,title,state,model) VALUES(99,'Test','GA','W-2')",[]).is_err());assert!(c.execute("INSERT INTO companies(name,kind) VALUES('Test','invalid')",[]).is_err());}#[test]fn html_escape(){assert_eq!(escape("<script>"),"&lt;script&gt;");}}
