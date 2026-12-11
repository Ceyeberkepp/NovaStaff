use axum::{extract::{State,Form},response::{Html,Redirect},routing::{get,post},Router,http::StatusCode};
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
 CREATE TABLE IF NOT EXISTS job_details(job_id INTEGER PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,external_ref TEXT NOT NULL,description TEXT NOT NULL,duration_weeks INTEGER NOT NULL CHECK(duration_weeks BETWEEN 0 AND 520),openings INTEGER NOT NULL CHECK(openings BETWEEN 1 AND 10000),pay_cents INTEGER NOT NULL CHECK(pay_cents BETWEEN 0 AND 1000000),bill_cents INTEGER NOT NULL CHECK(bill_cents BETWEEN 0 AND 1000000));
 CREATE TABLE IF NOT EXISTS candidates(id INTEGER PRIMARY KEY,name TEXT NOT NULL,skills TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS submissions(id INTEGER PRIMARY KEY,job_id INTEGER NOT NULL REFERENCES jobs(id),candidate_id INTEGER NOT NULL REFERENCES candidates(id),stage TEXT NOT NULL DEFAULT 'Submitted' CHECK(stage IN ('Submitted','Interview','Selected','Rejected')),UNIQUE(job_id,candidate_id));
 CREATE TABLE IF NOT EXISTS placements(id INTEGER PRIMARY KEY,submission_id INTEGER NOT NULL UNIQUE REFERENCES submissions(id),status TEXT NOT NULL DEFAULT 'Pending compliance review' CHECK(status IN ('Pending compliance review')));
 CREATE TABLE IF NOT EXISTS compliance_reviews(id INTEGER PRIMARY KEY,state TEXT NOT NULL CHECK(state IN ('GA','TN','AL','FL')),category TEXT NOT NULL CHECK(category IN ('Business registration','Employer withholding','Unemployment insurance','Staffing license','Workers compensation','E-Verify','Local license')),status TEXT NOT NULL CHECK(status IN ('Needs review','Pending','Evidence recorded','Not applicable - review recorded')),reference TEXT NOT NULL,notes TEXT NOT NULL,reviewed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);")
}
fn rows(c:&Connection,sql:&str)->rusqlite::Result<Vec<String>>{
 let mut st=c.prepare(sql)?;
 let n=st.column_count();
 let out=st.query_map([],|r|{let mut x=String::from("<tr>");for i in 0..n{let v:String=r.get(i)?;x.push_str(&format!("<td>{}</td>",escape(&v)));}x.push_str("</tr>");Ok(x)})?.collect();out
}
async fn home(State(db):State<Db>)->Result<Html<String>,Err>{
 let c=db.lock().map_err(|_|(StatusCode::INTERNAL_SERVER_ERROR,"Unavailable".into()))?;
 let mut h=String::from(include_str!("shell.html"));
 h.push_str("<section id='dashboard' class='workspace'><div class='eyebrow'>OVERVIEW</div><h2>Business dashboard</h2><p>Track recruitment and placement activity across your markets.</p><div class='cards'>");
 for (label,sql) in [("Companies","SELECT COUNT(*) FROM companies"),("Job requisitions","SELECT COUNT(*) FROM jobs"),("Candidates","SELECT COUNT(*) FROM candidates"),("Submissions","SELECT COUNT(*) FROM submissions"),("Pending placements","SELECT COUNT(*) FROM placements")] {
 let count:i64=c.query_row(sql,[],|r|r.get(0)).map_err(err)?;
 h.push_str(&format!("<div class='metric'><span>{label}</span><strong>{count}</strong></div>"));
 }
 h.push_str("</div><div class='panel'><h2>Recruitment workflow</h2><div class='workflow'><a href='#companies'>1. Add company</a><a href='#requisitions'>2. Create requisition</a><a href='#candidates'>3. Add candidate</a><a href='#submissions'>4. Submit &amp; interview</a><a href='#placements'>5. Placement review</a></div></div></section>");
 for (title,form,headers,query) in [
 ("Companies",r#"<form method="post" action="/companies"><input name="name" required maxlength="200" placeholder="Company name"><select name="kind"><option>Broker</option><option>Direct client</option></select><button>Add company</button></form>"#,"<th>ID</th><th>Name</th><th>Type</th>","SELECT CAST(id AS TEXT),name,kind FROM companies ORDER BY id DESC"),
 ("Requisitions",r#"<form method="post" action="/jobs"><input name="company_id" type="number" min="1" required placeholder="Company ID"><input name="title" required maxlength="200" placeholder="Job title"><select name="state"><option>GA</option><option>TN</option><option>AL</option><option>FL</option></select><select name="model"><option>W-2</option><option>1099</option><option>C2C</option><option>Direct hire</option></select><button>Add job</button></form>"#,"<th>ID</th><th>Company</th><th>Job</th><th>State</th><th>Model</th>","SELECT CAST(j.id AS TEXT),c.name,j.title,j.state,j.model FROM jobs j JOIN companies c ON c.id=j.company_id ORDER BY j.id DESC"),
 ("Candidates",r#"<form method="post" action="/candidates"><input name="name" required maxlength="200" placeholder="Synthetic candidate name"><input name="skills" maxlength="1000" placeholder="Skills"><button>Add candidate</button></form>"#,"<th>ID</th><th>Name</th><th>Skills</th>","SELECT CAST(id AS TEXT),name,skills FROM candidates ORDER BY id DESC"),
 ("Submissions",r#"<form method="post" action="/submissions"><input type="number" min="1" name="job_id" required placeholder="Job ID"><input type="number" min="1" name="candidate_id" required placeholder="Candidate ID"><button>Submit candidate</button></form><form method="post" action="/stage"><input type="number" min="1" name="id" required placeholder="Submission ID"><select name="stage"><option>Interview</option><option>Selected</option><option>Rejected</option></select><button>Update stage</button></form>"#,"<th>ID</th><th>Job</th><th>Candidate</th><th>Stage</th>","SELECT CAST(s.id AS TEXT),j.title,c.name,s.stage FROM submissions s JOIN jobs j ON j.id=s.job_id JOIN candidates c ON c.id=s.candidate_id ORDER BY s.id DESC"),
 ("Placements",r#"<form method="post" action="/placements"><input type="number" min="1" name="id" required placeholder="Selected submission ID"><button>Request placement review</button></form>"#,"<th>ID</th><th>Submission</th><th>Status</th>","SELECT CAST(id AS TEXT),CAST(submission_id AS TEXT),status FROM placements ORDER BY id DESC")
 ]{let id=title.to_lowercase();let data=rows(&c,query).map_err(err)?;h.push_str(&format!("<section class='workspace' id='{id}'><div class='toolbar'><h2>{title}</h2><input type='search' class='filter' aria-label='Filter records' placeholder='Search records'></div><details><summary>Add or update record</summary>{form}</details><div class='tablewrap'><table><thead><tr>{headers}</tr></thead><tbody>{}</tbody></table></div>{}</section>",data.join(""),if data.is_empty(){"<p class='empty'>No records yet. Add a record to get started.</p>"}else{""}));}
 h.push_str(r#"<section id="jobdetails" class="workspace"><div class="eyebrow">REQUISITION MANAGEMENT</div><h2>Job details &amp; rates</h2><p>Manage broker references, job descriptions, openings, contract duration and proposed hourly rates. Rates are in USD; gross spread excludes payroll taxes, insurance and overhead. Direct hire fees are not calculated here.</p><details open><summary>Set or update requisition details</summary><form method="post" action="/jobdetails"><label>Job ID <input name="job_id" type="number" min="1" required></label><label>Broker reference <input name="external_ref" maxlength="200"></label><label>Description <input name="description" maxlength="4000" required></label><label>Openings <input name="openings" type="number" min="1" max="10000" value="1" required></label><label>Duration (weeks; 0 unknown) <input name="duration_weeks" type="number" min="0" max="520" value="0" required></label><label>Pay USD/hour <input name="pay" type="number" min="0" max="10000" step="0.01" required></label><label>Bill USD/hour <input name="bill" type="number" min="0" max="10000" step="0.01" required></label><button>Save details</button></form></details><div class="toolbar"><h2>Requisition register</h2><input type="search" class="filter" aria-label="Search job details" placeholder="Search requisitions"></div><div class="tablewrap"><table><thead><tr><th>ID</th><th>Title</th><th>Reference</th><th>Description</th><th>Openings</th><th>Weeks</th><th>Pay/hr</th><th>Bill/hr</th><th>Spread/hr</th></tr></thead><tbody>"#);
 h.push_str(&rows(&c,"SELECT CAST(j.id AS TEXT),j.title,COALESCE(d.external_ref,''),COALESCE(d.description,''),COALESCE(CAST(d.openings AS TEXT),'Not set'),COALESCE(CAST(d.duration_weeks AS TEXT),'-'),CASE WHEN d.job_id IS NULL OR j.model='Direct hire' THEN '-' ELSE printf('$%.2f',d.pay_cents/100.0) END,CASE WHEN d.job_id IS NULL OR j.model='Direct hire' THEN '-' ELSE printf('$%.2f',d.bill_cents/100.0) END,CASE WHEN d.job_id IS NULL OR j.model='Direct hire' THEN '-' ELSE printf('$%.2f',(d.bill_cents-d.pay_cents)/100.0) END FROM jobs j LEFT JOIN job_details d ON j.id=d.job_id ORDER BY j.id DESC").map_err(err)?.join(""));
 h.push_str("</tbody></table></div></section>");
 h.push_str(r#"<section id="compliance" class="workspace"><div class="eyebrow">RISK &amp; REGISTRATION</div><h2>Multistate compliance</h2><p>Track evidence and applicability reviews. No status constitutes legal clearance or authorizes a placement.</p><div class="cards">"#);
 for state in ["GA","TN","AL","FL"] {
 let count:i64=c.query_row("SELECT COUNT(DISTINCT category) FROM compliance_reviews WHERE state=?1",[state],|r|r.get(0)).map_err(err)?;
 h.push_str(&format!("<div class='metric'><span>{state} · categories reviewed or tracked</span><strong>{count}/7</strong></div>"));
 }
 h.push_str(r#"</div><details open><summary>Record a compliance review</summary><form method="post" action="/compliance"><label>State <select name="state"><option>GA</option><option>TN</option><option>AL</option><option>FL</option></select></label><label>Category <select name="category"><option>Business registration</option><option>Employer withholding</option><option>Unemployment insurance</option><option>Staffing license</option><option>Workers compensation</option><option>E-Verify</option><option>Local license</option></select></label><label>Status <select name="status"><option>Needs review</option><option>Pending</option><option>Evidence recorded</option><option>Not applicable - review recorded</option></select></label><label>Evidence reference <input name="reference" maxlength="300" placeholder="Agency or document reference"></label><label>Review notes <input name="notes" maxlength="1000" required placeholder="Reason and next steps"></label><button>Save review</button></form></details><div class="toolbar"><h2>Review history</h2><input class="filter" type="search" aria-label="Search reviews" placeholder="Search reviews"></div><div class="tablewrap"><table><thead><tr><th>State</th><th>Category</th><th>Status</th><th>Evidence</th><th>Notes</th><th>Recorded UTC</th></tr></thead><tbody>"#);
 h.push_str(&rows(&c,"SELECT state,category,status,reference,notes,reviewed_at FROM compliance_reviews ORDER BY id DESC").map_err(err)?.join(""));
 h.push_str("</tbody></table></div></section>");
 h.push_str(r#"<section id="roadmap" class="workspace"><h2>Business operations</h2><p>These workspaces are planned and not yet operational.</p><div class="cards"><div class="metric">Contracts</div><div class="metric">Payroll &amp; timesheets</div><div class="metric">Accounting</div><div class="metric">Administration</div></div></section></main><script>function view(){let id=location.hash.slice(1)||'dashboard';if(!document.getElementById(id))id='dashboard';document.querySelectorAll('.workspace').forEach(e=>e.classList.toggle('active',e.id===id));document.querySelectorAll('nav a').forEach(a=>a.classList.toggle('active',a.getAttribute('href')==='#'+id));}window.addEventListener('hashchange',view);view();document.querySelectorAll('.filter').forEach(i=>i.addEventListener('input',()=>{let q=i.value.toLowerCase();i.closest('section').querySelectorAll('tbody tr').forEach(r=>r.hidden=!r.textContent.toLowerCase().includes(q));}));</script></body></html>"#);Ok(Html(h))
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
 if c.execute(sql,p).map_err(|_|bad())?!=1{return Err(bad());}let target=if sql.contains("INTO companies"){"/#companies"}else if sql.contains("INTO job_details"){"/#jobdetails"}else if sql.contains("INTO jobs"){"/#requisitions"}else if sql.contains("INTO candidates"){"/#candidates"}else if sql.contains("INTO compliance_reviews"){"/#compliance"}else if sql.contains("INTO placements"){"/#placements"}else{"/#submissions"};Ok(Redirect::to(target))
}
async fn company(State(db):State<Db>,Form(f):Form<Company>)->Result<Redirect,Err>{if !valid(&f.name,200){return Err(bad())}change(db,"INSERT INTO companies(name,kind) VALUES (?1,?2)",params![f.name.trim(),f.kind])}
async fn job(State(db):State<Db>,Form(f):Form<Job>)->Result<Redirect,Err>{if !valid(&f.title,200){return Err(bad())}change(db,"INSERT INTO jobs(company_id,title,state,model) VALUES (?1,?2,?3,?4)",params![f.company_id,f.title.trim(),f.state,f.model])}
async fn candidate(State(db):State<Db>,Form(f):Form<Candidate>)->Result<Redirect,Err>{if !valid(&f.name,200)||f.skills.len()>1000{return Err(bad())}change(db,"INSERT INTO candidates(name,skills) VALUES (?1,?2)",params![f.name.trim(),f.skills])}
async fn submission(State(db):State<Db>,Form(f):Form<Submission>)->Result<Redirect,Err>{change(db,"INSERT INTO submissions(job_id,candidate_id) VALUES (?1,?2)",params![f.job_id,f.candidate_id])}
async fn stage(State(db):State<Db>,Form(f):Form<Stage>)->Result<Redirect,Err>{change(db,"UPDATE submissions SET stage=?1 WHERE id=?2 AND NOT EXISTS(SELECT 1 FROM placements WHERE submission_id=?2)",params![f.stage,f.id])}
async fn placement(State(db):State<Db>,Form(f):Form<Id>)->Result<Redirect,Err>{change(db,"INSERT INTO placements(submission_id) SELECT id FROM submissions WHERE id=?1 AND stage='Selected'",params![f.id])}
#[derive(Deserialize)]struct Compliance{state:String,category:String,status:String,reference:String,notes:String}
async fn compliance(State(db):State<Db>,Form(f):Form<Compliance>)->Result<Redirect,Err>{
 if !valid(&f.notes,1000)||f.reference.len()>300||((f.status=="Evidence recorded"||f.status=="Not applicable - review recorded")&&!valid(&f.reference,300)){return Err(bad())}
 change(db,"INSERT INTO compliance_reviews(state,category,status,reference,notes) VALUES (?1,?2,?3,?4,?5)",params![f.state,f.category,f.status,f.reference.trim(),f.notes.trim()])
}
#[derive(Deserialize)]struct JobDetails{job_id:i64,external_ref:String,description:String,duration_weeks:i64,openings:i64,pay:String,bill:String}
fn cents(s:&str)->Option<i64>{
 let (whole,frac)=s.split_once('.').unwrap_or((s,""));
 if whole.is_empty()||!whole.bytes().all(|b|b.is_ascii_digit())||frac.len()>2||!frac.bytes().all(|b|b.is_ascii_digit()){return None;}
 let w=whole.parse::<i64>().ok()?;let f=if frac.is_empty(){0}else{frac.parse::<i64>().ok()?*if frac.len()==1{10}else{1}};
 let n=w.checked_mul(100)?.checked_add(f)?;if n<=1000000{Some(n)}else{None}
}
async fn jobdetails(State(db):State<Db>,Form(f):Form<JobDetails>)->Result<Redirect,Err>{
 if !valid(&f.description,4000)||f.external_ref.len()>200{return Err(bad())}
 let pay=cents(&f.pay).ok_or_else(bad)?;let bill=cents(&f.bill).ok_or_else(bad)?;
 change(db,"INSERT INTO job_details(job_id,external_ref,description,duration_weeks,openings,pay_cents,bill_cents) VALUES (?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(job_id) DO UPDATE SET external_ref=excluded.external_ref,description=excluded.description,duration_weeks=excluded.duration_weeks,openings=excluded.openings,pay_cents=excluded.pay_cents,bill_cents=excluded.bill_cents",params![f.job_id,f.external_ref.trim(),f.description.trim(),f.duration_weeks,f.openings,pay,bill])
}
#[tokio::main]async fn main()->Result<(),Box<dyn std::error::Error>>{
 let c=Connection::open("novastaff.db")?;init(&c)?;
 let app=Router::new().route("/",get(home)).route("/companies",post(company)).route("/jobs",post(job)).route("/candidates",post(candidate)).route("/submissions",post(submission)).route("/stage",post(stage)).route("/placements",post(placement)).route("/compliance",post(compliance)).route("/jobdetails",post(jobdetails)).with_state(Arc::new(Mutex::new(c)));
 let listener=tokio::net::TcpListener::bind("127.0.0.1:8080").await?;println!("NovaStaff development only: http://127.0.0.1:8080");axum::serve(listener,app).await?;Ok(())
}
#[cfg(test)]mod tests{use super::*;#[test]fn schema_guards(){let c=Connection::open_in_memory().unwrap();init(&c).unwrap();assert!(c.execute("INSERT INTO jobs(company_id,title,state,model) VALUES(99,'Test','GA','W-2')",[]).is_err());assert!(c.execute("INSERT INTO companies(name,kind) VALUES('Test','invalid')",[]).is_err());}#[test]fn compliance_state_guard(){let c=Connection::open_in_memory().unwrap();init(&c).unwrap();assert!(c.execute("INSERT INTO compliance_reviews(state,category,status,reference,notes) VALUES('XX','Staffing license','Pending','','test')",[]).is_err());assert_eq!(c.execute("INSERT INTO compliance_reviews(state,category,status,reference,notes) VALUES('GA','Staffing license','Needs review','','test')",[]).unwrap(),1);}#[test]fn exact_money(){assert_eq!(cents("35.09"),Some(3509));assert_eq!(cents("35.9"),Some(3590));assert_eq!(cents("1.001"),None);assert_eq!(cents("-1"),None);assert_eq!(cents("10000.01"),None);}#[test]fn html_escape(){assert_eq!(escape("<script>"),"&lt;script&gt;");}}
