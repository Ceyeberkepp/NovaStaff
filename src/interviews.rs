use axum::{extract::{State,Form,Extension},response::Redirect,http::StatusCode};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,escape,valid,portal::Principal};
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS candidate_releases(submission_id INTEGER PRIMARY KEY REFERENCES submissions(id),consent_ref TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP); CREATE TABLE IF NOT EXISTS interview_requests(id INTEGER PRIMARY KEY,submission_id INTEGER NOT NULL REFERENCES submissions(id),requested_by TEXT NOT NULL REFERENCES company_portal_accounts(username),proposed_date TEXT NOT NULL,proposed_time TEXT NOT NULL,zone TEXT NOT NULL,mode TEXT NOT NULL CHECK(mode IN ('Video','Phone','On-site')),status TEXT NOT NULL DEFAULT 'Requested' CHECK(status IN ('Requested','Confirmed','Declined','Cancelled')),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP); CREATE UNIQUE INDEX IF NOT EXISTS one_pending_interview ON interview_requests(submission_id) WHERE status='Requested';")
}
pub fn admin(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="interviews" class="workspace"><div class="eyebrow">RECRUITMENT</div><h2>Candidate sharing and interviews</h2><p>Record candidate permission before releasing the candidate name and skills to the company attached to a submission. Revoking access prevents future portal display but cannot retract information already seen.</p><form method="post" action="/candidate-release"><label>Submission ID <input name="id" type="number" required min="1"></label><label>Consent or revocation reference <input name="reference" maxlength="300" required></label><label>Access <select name="enabled"><option value="1">Release</option><option value="0">Revoke</option></select></label><button>Save access</button></form><table><thead><tr><th>Submission</th><th>Candidate</th><th>Company</th><th>Consent reference</th><th>Access</th></tr></thead><tbody>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(r.submission_id AS TEXT),a.name,c.name,r.consent_ref,CASE r.enabled WHEN 1 THEN 'Released' ELSE 'Revoked' END FROM candidate_releases r JOIN submissions s ON s.id=r.submission_id JOIN candidates a ON a.id=s.candidate_id JOIN jobs j ON j.id=s.job_id JOIN companies c ON c.id=j.company_id").map_err(err)?.join(""));
 h.push_str(r#"</tbody></table><h2>Interview requests</h2><p>Confirm only after coordinating with the candidate. No calendar invitation is automatically sent.</p><form method="post" action="/interview-review"><label>Request ID <input name="id" type="number" min="1" required></label><label>Decision <select name="status"><option>Confirmed</option><option>Declined</option><option>Cancelled</option></select></label><button>Save decision</button></form><table><thead><tr><th>ID</th><th>Company</th><th>Submission</th><th>Date</th><th>Time</th><th>Zone</th><th>Mode</th><th>Status</th></tr></thead><tbody>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(i.id AS TEXT),c.name,CAST(i.submission_id AS TEXT),i.proposed_date,i.proposed_time,i.zone,i.mode,i.status FROM interview_requests i JOIN submissions s ON s.id=i.submission_id JOIN jobs j ON j.id=s.job_id JOIN companies c ON c.id=j.company_id ORDER BY i.id DESC").map_err(err)?.join(""));
 h.push_str("</tbody></table></section>");Ok(())
}
#[derive(Deserialize)]pub struct Release{id:i64,reference:String,enabled:i64}
pub async fn release(State(db):State<Db>,Form(f):Form<Release>)->Result<Redirect,Err>{
 if !valid(&f.reference,300)||!matches!(f.enabled,0|1){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 tx.execute("INSERT INTO candidate_releases(submission_id,consent_ref,enabled) VALUES(?1,?2,?3) ON CONFLICT(submission_id) DO UPDATE SET consent_ref=excluded.consent_ref,enabled=excluded.enabled,updated_at=CURRENT_TIMESTAMP",params![f.id,f.reference.trim(),f.enabled]).map_err(|_|bad())?;
 if f.enabled==0{tx.execute("UPDATE interview_requests SET status='Cancelled' WHERE submission_id=?1 AND status IN ('Requested','Confirmed')",params![f.id]).map_err(err)?;}
 tx.commit().map_err(err)?;Ok(Redirect::to("/#interviews"))
}
pub fn company_view(c:&Connection,id:i64,h:&mut String)->Result<(),Err>{
 h.push_str("<section><h2>Shared candidates and interview requests</h2><p>Only explicitly released submissions are displayed. Proposed times require staff confirmation.</p>");
 let mut q=c.prepare("SELECT s.id,a.name,a.skills,j.title,s.stage FROM candidate_releases r JOIN submissions s ON s.id=r.submission_id JOIN candidates a ON a.id=s.candidate_id JOIN jobs j ON j.id=s.job_id WHERE j.company_id=?1 AND r.enabled=1 AND s.stage!='Rejected'").map_err(err)?;
 let rows=q.query_map(params![id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?))).map_err(err)?;
 for row in rows{let(s,name,skills,job,stage)=row.map_err(err)?;h.push_str(&format!(r#"<h3>{} — {}</h3><p>{} · {}</p><form method="post" action="/company-portal/interview"><input type="hidden" name="submission_id" value="{s}"><label>Proposed date <input name="date" type="date" required></label><label>Local time <input name="time" type="time" required></label><label>Time zone <select name="zone"><option>America/New_York</option><option>America/Chicago</option><option>UTC</option></select></label><label>Mode <select name="mode"><option>Video</option><option>Phone</option><option>On-site</option></select></label><button>Request interview</button></form>"#,escape(&name),escape(&job),escape(&skills),escape(&stage)));}
 let mut q=c.prepare("SELECT i.proposed_date,i.proposed_time,i.zone,i.mode,i.status,j.title FROM interview_requests i JOIN candidate_releases r ON r.submission_id=i.submission_id JOIN submissions s ON s.id=i.submission_id JOIN jobs j ON j.id=s.job_id WHERE j.company_id=?1 AND r.enabled=1 AND s.stage!='Rejected' ORDER BY i.id DESC").map_err(err)?;
 let rows=q.query_map(params![id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?))).map_err(err)?;
 for row in rows{let(d,t,z,m,s,j)=row.map_err(err)?;h.push_str(&format!("<p>{} · {} {} {} · {} · {}</p>",escape(&j),escape(&d),escape(&t),escape(&z),escape(&m),escape(&s)));}
 h.push_str("</section>");Ok(())
}
fn time_valid(s:&str)->bool{let b=s.as_bytes();b.len()==5&&b[2]==b':'&&[0,1,3,4].into_iter().all(|i|b[i].is_ascii_digit())&&s[..2].parse::<u8>().map(|x|x<24).unwrap_or(false)&&s[3..].parse::<u8>().map(|x|x<60).unwrap_or(false)}
#[derive(Deserialize)]pub struct Request{submission_id:i64,date:String,time:String,zone:String,mode:String}
pub async fn request(State(db):State<Db>,Extension(actor):Extension<Principal>,Form(f):Form<Request>)->Result<Redirect,Err>{
 if !crate::valid_date(&f.date)||!time_valid(&f.time)||!matches!(f.zone.as_str(),"America/New_York"|"America/Chicago"|"UTC")||!matches!(f.mode.as_str(),"Video"|"Phone"|"On-site"){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 if c.execute("INSERT INTO interview_requests(submission_id,requested_by,proposed_date,proposed_time,zone,mode) SELECT s.id,?2,?3,?4,?5,?6 FROM submissions s JOIN jobs j ON j.id=s.job_id JOIN candidate_releases r ON r.submission_id=s.id JOIN company_portal_accounts a ON a.company_id=j.company_id JOIN staff_users u ON u.username=a.username WHERE s.id=?1 AND a.username=?2 AND u.enabled=1 AND r.enabled=1 AND s.stage IN ('Submitted','Interview') AND ?3>=date('now','-1 day')",params![f.submission_id,actor.0,f.date,f.time,f.zone,f.mode]).map_err(|_|bad())?!=1{return Err((StatusCode::BAD_REQUEST,"Interview request unavailable".into()))}
 Ok(Redirect::to("/company-portal"))
}
#[derive(Deserialize)]pub struct Review{id:i64,status:String}
pub async fn review(State(db):State<Db>,Form(f):Form<Review>)->Result<Redirect,Err>{
 if !matches!(f.status.as_str(),"Confirmed"|"Declined"|"Cancelled"){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 if c.execute("UPDATE interview_requests SET status=?1 WHERE id=?2 AND (status='Requested' OR (status='Confirmed' AND ?1='Cancelled')) AND (?1!='Confirmed' OR EXISTS(SELECT 1 FROM candidate_releases r JOIN submissions s ON s.id=r.submission_id WHERE r.submission_id=interview_requests.submission_id AND r.enabled=1 AND s.stage IN ('Submitted','Interview')))",params![f.status,f.id]).map_err(|_|bad())?!=1{return Err(bad())}
 Ok(Redirect::to("/#interviews"))
}
#[cfg(test)]mod tests{use super::*;#[test]fn times(){assert!(time_valid("09:30"));assert!(!time_valid("24:00"));assert!(!time_valid("12:60"));assert!(!time_valid("é:00"));}}

pub fn candidate_view(c:&Connection,id:i64,h:&mut String)->Result<(),Err>{
 h.push_str("<section><h2>My interviews</h2><p>Confirmed times are coordinated by NovaStaff. Contact your recruiter for meeting details.</p><table><tr><th>Job</th><th>Date</th><th>Local time</th><th>Time zone</th><th>Mode</th><th>Status</th></tr>");
 let mut q=c.prepare("SELECT j.title,i.proposed_date,i.proposed_time,i.zone,i.mode,i.status FROM interview_requests i JOIN submissions s ON s.id=i.submission_id JOIN jobs j ON j.id=s.job_id WHERE s.candidate_id=?1 AND i.status IN ('Confirmed','Cancelled') ORDER BY i.proposed_date DESC,i.proposed_time DESC").map_err(err)?;
 let rows=q.query_map(params![id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?))).map_err(err)?;
 for row in rows{let(j,d,t,z,m,s)=row.map_err(err)?;h.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",escape(&j),escape(&d),escape(&t),escape(&z),escape(&m),escape(&s)));}
 h.push_str("</table></section>");Ok(())
}
