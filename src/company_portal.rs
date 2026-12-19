use axum::{extract::{State,Form,Extension},response::{Html,Redirect},http::StatusCode};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,escape,valid,portal::Principal};
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS company_portal_accounts(username TEXT PRIMARY KEY REFERENCES staff_users(username),company_id INTEGER NOT NULL REFERENCES companies(id)); CREATE TABLE IF NOT EXISTS company_requisitions(id INTEGER PRIMARY KEY,company_id INTEGER NOT NULL REFERENCES companies(id),submitted_by TEXT NOT NULL REFERENCES company_portal_accounts(username),title TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('GA','TN','AL','FL')),model TEXT NOT NULL CHECK(model IN ('W-2','1099','C2C','Direct hire')),description TEXT NOT NULL,openings INTEGER NOT NULL CHECK(openings BETWEEN 1 AND 10000),status TEXT NOT NULL DEFAULT 'Submitted' CHECK(status IN ('Submitted','Under review','Accepted','Declined')),review_note TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP); CREATE TABLE IF NOT EXISTS requisition_jobs(requisition_id INTEGER PRIMARY KEY REFERENCES company_requisitions(id),job_id INTEGER NOT NULL UNIQUE REFERENCES jobs(id),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP); CREATE TABLE IF NOT EXISTS company_time_reviews(timesheet_id INTEGER PRIMARY KEY REFERENCES timesheets(id),reviewer TEXT NOT NULL REFERENCES company_portal_accounts(username),decision TEXT NOT NULL CHECK(decision IN ('Confirmed','Disputed')),note TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);")
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="company-portals" class="workspace"><div class="eyebrow">CLIENT SERVICES</div><h2>Broker and client portal accounts</h2><p>Company-scoped accounts require MFA. Requisitions are requests only and do not automatically create jobs or authorize hiring.</p><form method="post" action="/company-portal-accounts"><label>Company ID <input name="company_id" type="number" min="1" required></label><label>Username <input name="username" maxlength="64" required></label><label>Initial password <input name="password" type="password" minlength="12" maxlength="72" required autocomplete="new-password"></label><button>Create company account</button></form><div class="tablewrap"><table><thead><tr><th>Username</th><th>Company</th><th>Type</th><th>Status</th></tr></thead><tbody>"#);
 h.push_str(&crate::rows(c,"SELECT a.username,c.name,c.kind,CASE u.enabled WHEN 1 THEN 'Enabled' ELSE 'Disabled' END FROM company_portal_accounts a JOIN companies c ON c.id=a.company_id JOIN staff_users u ON u.username=a.username ORDER BY a.username").map_err(err)?.join(""));
 h.push_str(r#"</tbody></table></div><h2>Incoming requisitions</h2><form method="post" action="/company-requisition-review"><label>Request ID <input name="id" type="number" min="1" required></label><label>Status <select name="status"><option>Under review</option><option>Accepted</option><option>Declined</option></select></label><label>Client-visible review note <input name="note" maxlength="1000" required></label><button>Save review</button></form><form method="post" action="/company-requisition-convert"><label>Accepted request ID <input name="id" type="number" min="1" required></label><button>Create internal job</button></form><p>Conversion creates one unpublished internal job. Staff must configure rates and job details separately before enabling time entry.</p><div class="tablewrap"><table><thead><tr><th>ID</th><th>Company</th><th>Title</th><th>State</th><th>Model</th><th>Openings</th><th>Description</th><th>Status</th><th>Note</th><th>Linked job</th></tr></thead><tbody>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(r.id AS TEXT),c.name,r.title,r.state,r.model,CAST(r.openings AS TEXT),r.description,r.status,r.review_note,COALESCE(CAST(x.job_id AS TEXT),'Not converted') FROM company_requisitions r JOIN companies c ON c.id=r.company_id LEFT JOIN requisition_jobs x ON x.requisition_id=r.id ORDER BY r.id DESC").map_err(err)?.join(""));
 h.push_str(r#"</tbody></table></div><h2>Company timesheet feedback</h2><p>Company confirmation is evidence only; internal payroll and invoice approval remains separate.</p><div class="tablewrap"><table><thead><tr><th>Timesheet</th><th>Company</th><th>Reviewer</th><th>Decision</th><th>Note</th><th>UTC</th></tr></thead><tbody>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(v.timesheet_id AS TEXT),c.name,v.reviewer,v.decision,v.note,v.created_at FROM company_time_reviews v JOIN timesheets t ON t.id=v.timesheet_id JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id JOIN companies c ON c.id=j.company_id ORDER BY v.created_at DESC").map_err(err)?.join(""));
 h.push_str("</tbody></table></div></section>");Ok(())
}
#[derive(Deserialize)]pub struct Create{company_id:i64,username:String,password:String}
pub async fn create(State(db):State<Db>,Form(f):Form<Create>)->Result<Redirect,Err>{
 let user=f.username.trim().to_ascii_lowercase();
 if !crate::staff_name(&user)||!(12..=72).contains(&f.password.len()){return Err(bad())}
 let hash=tokio::task::spawn_blocking(move||bcrypt::hash(f.password,12)).await.map_err(|_|bad())?.map_err(|_|bad())?;
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 tx.execute("INSERT INTO staff_users(username,password_hash,role) VALUES(?1,?2,'Recruiter')",params![user,hash]).map_err(|_|bad())?;
 tx.execute("INSERT INTO company_portal_accounts(username,company_id) VALUES(?1,?2)",params![user,f.company_id]).map_err(|_|bad())?;
 tx.execute("INSERT INTO mfa_reenroll(username) VALUES(?1)",params![user]).map_err(err)?;
 tx.commit().map_err(err)?;Ok(Redirect::to("/#company-portals"))
}
fn company(c:&Connection,user:&str)->Result<i64,Err>{
 c.query_row("SELECT a.company_id FROM company_portal_accounts a JOIN staff_users u ON u.username=a.username WHERE a.username=?1 AND u.enabled=1",params![user],|r|r.get(0)).map_err(|_|(StatusCode::FORBIDDEN,"Company account required".into()))
}
pub async fn home(State(db):State<Db>,Extension(actor):Extension<Principal>)->Result<Html<String>,Err>{
 let c=db.lock().map_err(|_|bad())?;let id=company(&c,&actor.0)?;
 let(name,kind):(String,String)=c.query_row("SELECT name,kind FROM companies WHERE id=?1",params![id],|r|Ok((r.get(0)?,r.get(1)?))).map_err(err)?;
 let mut h=format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NovaStaff company portal</title><style>body{{font:15px system-ui;background:#f5f7fa;color:#182536;max-width:1000px;margin:32px auto;padding:20px}}section{{background:white;padding:24px;margin:20px 0;border-radius:12px;overflow:auto}}table{{width:100%;border-collapse:collapse}}td,th{{padding:10px;text-align:left;border-bottom:1px solid #ddd}}input,button,select,textarea{{padding:10px;font:inherit}}label{{display:block;margin:12px 0}}button{{background:#176d69;color:white;border:0;border-radius:6px}}</style></head><body><img src="/assets/brand/logo-light.svg" width="220" alt="NovaStaff"><h1>{} portal</h1><p>Welcome, {}.</p><form method="post" action="/logout"><button>Sign out</button></form><p><a href="/password">Change password</a> · <a href="/mfa">MFA</a> · <a href="/company-portal/developer">Developer portal</a> · <a href="/signing">Sign documents</a></p><section><h2>Submit a staffing request</h2><form method="post" action="/company-portal/request"><label>Job title <input name="title" maxlength="200" required></label><label>State <select name="state"><option>GA</option><option>TN</option><option>AL</option><option>FL</option></select></label><label>Engagement model <select name="model"><option>W-2</option><option>1099</option><option>C2C</option><option>Direct hire</option></select></label><label>Openings <input name="openings" type="number" min="1" max="10000" required></label><label>Requirements <textarea name="description" maxlength="4000" required></textarea></label><button>Submit for review</button></form><p>Requests are subject to classification and compliance review.</p></section><section><h2>My company requisitions</h2><table><tr><th>Title</th><th>State</th><th>Model</th><th>Openings</th><th>Status</th><th>Review</th></tr>"#,escape(&kind),escape(&name));
 let mut q=c.prepare("SELECT title,state,model,openings,status,review_note FROM company_requisitions WHERE company_id=?1 ORDER BY id DESC").map_err(err)?;
 let list=q.query_map(params![id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?))).map_err(err)?;
 for row in list{let(t,s,m,n,status,note)=row.map_err(err)?;h.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{n}</td><td>{}</td><td>{}</td></tr>",escape(&t),escape(&s),escape(&m),escape(&status),escape(&note)));}
 h.push_str("</table></section><section><h2>Company timesheet review</h2><p>Confirm or dispute submitted hours. This does not authorize payroll or invoice payment.</p><table><tr><th>Job</th><th>Assignment</th><th>Date</th><th>Minutes</th><th>Internal status</th><th>Company review</th></tr>");
 let mut q=c.prepare("SELECT t.id,j.title,p.id,t.work_date,t.minutes,t.status,COALESCE(v.decision,'') FROM timesheets t JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id LEFT JOIN company_time_reviews v ON v.timesheet_id=t.id WHERE j.company_id=?1 ORDER BY t.work_date DESC,t.id DESC").map_err(err)?;
 let list=q.query_map(params![id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?))).map_err(err)?;
 for row in list{let(t,job,p,d,m,status,decision)=row.map_err(err)?;
 h.push_str(&format!("<tr><td>{}</td><td>#{p}</td><td>{}</td><td>{m}</td><td>{}</td><td>",escape(&job),escape(&d),escape(&status)));
 if decision.is_empty()&&status=="Submitted"{h.push_str(&format!("<form method='post' action='/company-portal/time-review'><input type='hidden' name='id' value='{t}'><select name='decision'><option>Confirmed</option><option>Disputed</option></select><input name='note' maxlength='1000' required placeholder='Review note'><button>Record</button></form>"));}else{h.push_str(&escape(if decision.is_empty(){"Not reviewed"}else{&decision}));}
 h.push_str("</td></tr>");}
 h.push_str("</table></section>");billing(&c,id,&mut h)?;pipeline(&c,id,&mut h)?;crate::interviews::company_view(&c,id,&mut h)?;
 crate::notifications::render(&c,&actor.0,&mut h)?;
 h.push_str("</body></html>");Ok(Html(h))
}
#[derive(Deserialize)]pub struct Request{title:String,state:String,model:String,description:String,openings:i64}
pub async fn request(State(db):State<Db>,Extension(actor):Extension<Principal>,Form(f):Form<Request>)->Result<Redirect,Err>{
 if !valid(&f.title,200)||!valid(&f.description,4000)||!(1..=10000).contains(&f.openings)||!matches!(f.state.as_str(),"GA"|"TN"|"AL"|"FL")||!matches!(f.model.as_str(),"W-2"|"1099"|"C2C"|"Direct hire"){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;let id=company(&c,&actor.0)?;
 c.execute("INSERT INTO company_requisitions(company_id,submitted_by,title,state,model,description,openings) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![id,actor.0,f.title.trim(),f.state,f.model,f.description.trim(),f.openings]).map_err(|_|bad())?;
 Ok(Redirect::to("/company-portal"))
}
#[derive(Deserialize)]pub struct Review{id:i64,status:String,note:String}
pub async fn review(State(db):State<Db>,Form(f):Form<Review>)->Result<Redirect,Err>{
 if !valid(&f.note,1000)||!matches!(f.status.as_str(),"Under review"|"Accepted"|"Declined"){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 if c.execute("UPDATE company_requisitions SET status=?1,review_note=?2 WHERE id=?3 AND status IN ('Submitted','Under review')",params![f.status,f.note.trim(),f.id]).map_err(|_|bad())?!=1{return Err(bad())}
 Ok(Redirect::to("/#company-portals"))
}

#[derive(Deserialize)]pub struct Convert{id:i64}
pub async fn convert(State(db):State<Db>,Form(f):Form<Convert>)->Result<Redirect,Err>{
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 if tx.execute("INSERT INTO jobs(company_id,title,state,model) SELECT company_id,title,state,model FROM company_requisitions WHERE id=?1 AND status='Accepted' AND NOT EXISTS(SELECT 1 FROM requisition_jobs WHERE requisition_id=?1)",params![f.id]).map_err(|_|bad())?!=1{return Err(bad())}
 let job=tx.last_insert_rowid();
 tx.execute("INSERT INTO requisition_jobs(requisition_id,job_id) VALUES(?1,?2)",params![f.id,job]).map_err(err)?;
 tx.commit().map_err(err)?;Ok(Redirect::to("/#company-portals"))
}
#[derive(Deserialize)]pub struct TimeReview{id:i64,decision:String,note:String}
pub async fn time_review(State(db):State<Db>,Extension(actor):Extension<Principal>,Form(f):Form<TimeReview>)->Result<Redirect,Err>{
 if !valid(&f.note,1000)||!matches!(f.decision.as_str(),"Confirmed"|"Disputed"){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;let company_id=company(&c,&actor.0)?;
 if c.execute("INSERT INTO company_time_reviews(timesheet_id,reviewer,decision,note) SELECT t.id,?2,?3,?4 FROM timesheets t JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id WHERE t.id=?1 AND j.company_id=?5 AND t.status='Submitted'",params![f.id,actor.0,f.decision,f.note.trim(),company_id]).map_err(|_|bad())?!=1{return Err(bad())}
 Ok(Redirect::to("/company-portal"))
}

fn money(cents:i64)->String{format!("{}{}.{:02}", '$', cents/100,cents%100)}
fn billing(c:&Connection,id:i64,h:&mut String)->Result<(),Err>{
 let mut q=c.prepare("SELECT i.id,i.reference,i.issued_date,i.due_date,i.amount_cents,COALESCE((SELECT SUM(amount_cents) FROM invoice_payments WHERE invoice_id=i.id),0),i.due_date<date('now') FROM issued_invoices i JOIN invoice_drafts d ON d.id=i.draft_id JOIN timesheets t ON t.id=d.timesheet_id JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id WHERE j.company_id=?1 ORDER BY i.issued_date DESC,i.id DESC").map_err(err)?;
 let list=q.query_map(params![id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?,r.get::<_,i64>(5)?,r.get::<_,bool>(6)?))).map_err(err)?;
 h.push_str("<section><h2>Invoices and balances</h2><p>Read-only issued invoices and recorded receipts in USD. No online payment processing.</p><table><tr><th>Reference</th><th>Issued</th><th>Due</th><th>Amount</th><th>Paid</th><th>Balance</th><th>Status</th><th>Record</th></tr>");
 let(mut total,mut paid)=(0i64,0i64);
 for row in list{let(invoice,reference,issued,due,amount,received,late)=row.map_err(err)?;
 total=total.checked_add(amount).ok_or_else(bad)?;paid=paid.checked_add(received).ok_or_else(bad)?;
 let balance=amount-received;let status=if balance==0{"Paid"}else if late{"Overdue"}else if received>0{"Partially paid"}else{"Open"};
 h.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{status}</td><td><a href='/company-portal/invoice?id={invoice}'>Print / Save PDF</a></td></tr>",escape(&reference),escape(&issued),escape(&due),money(amount),money(received),money(balance)));}
 h.push_str(&format!("</table><p><strong>Total issued: {} · Received: {} · Outstanding: {}</strong></p></section>",money(total),money(paid),money(total-paid)));
 h.push_str("<section><h2>Payment history</h2><table><tr><th>Invoice</th><th>Received date</th><th>Amount</th></tr>");
 let mut q=c.prepare("SELECT i.reference,v.received_date,v.amount_cents FROM invoice_payments v JOIN issued_invoices i ON i.id=v.invoice_id JOIN invoice_drafts d ON d.id=i.draft_id JOIN timesheets t ON t.id=d.timesheet_id JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id WHERE j.company_id=?1 ORDER BY v.received_date DESC,v.id DESC").map_err(err)?;
 let list=q.query_map(params![id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?))).map_err(err)?;
 for row in list{let(reference,date,amount)=row.map_err(err)?;h.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td></tr>",escape(&reference),escape(&date),money(amount)));}
 h.push_str("</table></section>");Ok(())
}
fn pipeline(c:&Connection,id:i64,h:&mut String)->Result<(),Err>{
 h.push_str("<section><h2>Recruitment pipeline</h2><p>Company job-level application counts. Candidate identities, contact details and internal notes are not disclosed.</p><table><tr><th>Job</th><th>Submitted</th><th>Interview</th><th>Selected</th><th>Rejected</th></tr>");
 let mut q=c.prepare("SELECT j.title,COUNT(CASE WHEN s.stage='Submitted' THEN 1 END),COUNT(CASE WHEN s.stage='Interview' THEN 1 END),COUNT(CASE WHEN s.stage='Selected' THEN 1 END),COUNT(CASE WHEN s.stage='Rejected' THEN 1 END) FROM jobs j LEFT JOIN submissions s ON s.job_id=j.id WHERE j.company_id=?1 GROUP BY j.id,j.title ORDER BY j.id DESC").map_err(err)?;
 let list=q.query_map(params![id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?))).map_err(err)?;
 for row in list{let(job,a,b,c,d)=row.map_err(err)?;h.push_str(&format!("<tr><td>{}</td><td>{a}</td><td>{b}</td><td>{c}</td><td>{d}</td></tr>",escape(&job)));}
 h.push_str("</table></section>");Ok(())
}
#[cfg(test)]mod tests{use super::*;#[test]fn money_format(){assert_eq!(money(12345),"$123.45");assert_eq!(money(5),"$0.05");}}

#[derive(Deserialize)]pub struct InvoiceQuery{id:i64}
pub async fn invoice(State(db):State<Db>,Extension(actor):Extension<Principal>,axum::extract::Query(f):axum::extract::Query<InvoiceQuery>)->Result<Html<String>,Err>{
 let c=db.lock().map_err(|_|bad())?;let company_id=company(&c,&actor.0)?;
 let (reference,client,issued,due,amount,work_date,minutes,rate):(String,String,String,String,i64,String,i64,i64)=c.query_row("SELECT i.reference,i.company_name,i.issued_date,i.due_date,i.amount_cents,t.work_date,t.minutes,t.bill_cents FROM issued_invoices i JOIN invoice_drafts d ON d.id=i.draft_id JOIN timesheets t ON t.id=d.timesheet_id JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id WHERE i.id=?1 AND j.company_id=?2",params![f.id,company_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?))).map_err(|e|match e{rusqlite::Error::QueryReturnedNoRows=>(StatusCode::NOT_FOUND,"Invoice not found".into()),other=>err(other)})?;
 Ok(Html(format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NovaStaff invoice record</title><style>body{{font:16px system-ui;color:#182536;max-width:760px;margin:32px auto;padding:24px}}h1{{color:#176d69}}table{{width:100%;border-collapse:collapse}}td,th{{padding:12px;text-align:left;border-bottom:1px solid #ddd}}@media print{{.actions{{display:none}}}}</style></head><body><p class="actions"><a href="/company-portal">Back to portal</a> · Use browser Print / Save as PDF.</p><img src="/assets/brand/logo-light.svg" width="220" alt="NovaStaff"><h1>Invoice record</h1><p>Reference: {}</p><p>Bill to: {}</p><p>Issued: {} · Due: {}</p><table><tr><th>Service date</th><th>Minutes</th><th>Hourly rate</th><th>Amount</th></tr><tr><td>{}</td><td>{minutes}</td><td>{}</td><td>{}</td></tr></table><h2>Total: {}</h2><p>Tax and remittance details are not configured. Contact NovaStaff for payment instructions.</p></body></html>"#,escape(&reference),escape(&client),escape(&issued),escape(&due),escape(&work_date),money(rate),money(amount),money(amount))))
}
