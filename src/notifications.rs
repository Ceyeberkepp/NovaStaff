use axum::{extract::{State,Extension,Form},response::Redirect};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,escape,portal::Principal};

pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch(r#"
 CREATE TABLE IF NOT EXISTS portal_notifications(
 id INTEGER PRIMARY KEY,username TEXT NOT NULL REFERENCES staff_users(username),
 topic TEXT NOT NULL,message TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 read_at TEXT);
 CREATE INDEX IF NOT EXISTS portal_notifications_owner ON portal_notifications(username,read_at,id);
 CREATE TRIGGER IF NOT EXISTS notice_submission_stage AFTER UPDATE OF stage ON submissions
 WHEN NEW.stage<>OLD.stage BEGIN
 INSERT INTO portal_notifications(username,topic,message)
 SELECT a.username,'Application update','An application status changed to '||NEW.stage||'. Open your applications for details.'
 FROM portal_accounts a JOIN staff_users u ON u.username=a.username
 WHERE a.candidate_id=NEW.candidate_id AND u.enabled=1;
 END;
 CREATE TRIGGER IF NOT EXISTS notice_interview_status AFTER UPDATE OF status ON interview_requests
 WHEN NEW.status<>OLD.status BEGIN
 INSERT INTO portal_notifications(username,topic,message)
 SELECT a.username,'Interview update','An interview was '||lower(NEW.status)||'. Check your interview dashboard.'
 FROM portal_accounts a JOIN submissions s ON s.candidate_id=a.candidate_id JOIN staff_users u ON u.username=a.username
 WHERE s.id=NEW.submission_id AND u.enabled=1 AND NEW.status IN ('Confirmed','Cancelled');
 INSERT INTO portal_notifications(username,topic,message)
 SELECT a.username,'Interview update','An interview request was '||lower(NEW.status)||'. Open your company portal for details.'
 FROM company_portal_accounts a JOIN staff_users u ON u.username=a.username
 JOIN jobs j ON j.company_id=a.company_id JOIN submissions s ON s.job_id=j.id
 JOIN candidate_releases r ON r.submission_id=s.id
 WHERE s.id=NEW.submission_id AND u.enabled=1 AND r.enabled=1;
 END;
 CREATE TRIGGER IF NOT EXISTS notice_requisition_status AFTER UPDATE OF status ON company_requisitions
 WHEN NEW.status<>OLD.status BEGIN
 INSERT INTO portal_notifications(username,topic,message)
 SELECT a.username,'Staffing request update','A staffing requisition status changed to '||NEW.status||'. Open your requisitions for details.'
 FROM company_portal_accounts a JOIN staff_users u ON u.username=a.username
 WHERE a.company_id=NEW.company_id AND u.enabled=1;
 END;
 CREATE TRIGGER IF NOT EXISTS notice_time_status AFTER UPDATE OF status ON timesheets
 WHEN NEW.status<>OLD.status BEGIN
 INSERT INTO portal_notifications(username,topic,message)
 SELECT a.username,'Timesheet update','A timesheet was '||lower(NEW.status)||'. Open your timesheet history.'
 FROM portal_accounts a JOIN staff_users u ON u.username=a.username
 JOIN submissions s ON s.candidate_id=a.candidate_id JOIN placements p ON p.submission_id=s.id
 WHERE p.id=NEW.placement_id AND a.kind='Worker' AND u.enabled=1;
 END;
 "#)
}
pub fn render(c:&Connection,user:&str,h:&mut String)->Result<(),Err>{
 let unread:i64=c.query_row("SELECT COUNT(*) FROM portal_notifications WHERE username=?1 AND read_at IS NULL",params![user],|r|r.get(0)).map_err(err)?;
 h.push_str(&format!("<section><h2>Notifications ({unread} unread)</h2><p>Recent account activity. Up to 50 notifications shown.</p>"));
 if unread>0{h.push_str("<form method='post' action='/portal/notifications/read-all'><button>Mark all as read</button></form>");}
 let mut q=c.prepare("SELECT id,topic,message,created_at,read_at IS NOT NULL FROM portal_notifications WHERE username=?1 ORDER BY id DESC LIMIT 50").map_err(err)?;
 let list=q.query_map(params![user],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,bool>(4)?))).map_err(err)?;
 for row in list{let(id,topic,message,created,read)=row.map_err(err)?;
 h.push_str(&format!("<article><h3>{}</h3><p>{}</p><small>{} UTC · {}</small>",escape(&topic),escape(&message),escape(&created),if read{"Read"}else{"Unread"}));
 if !read{h.push_str(&format!("<form method='post' action='/portal/notifications/read'><input type='hidden' name='id' value='{id}'><button>Mark read</button></form>"));}
 h.push_str("</article>");}
 h.push_str("</section>");Ok(())
}
#[derive(Deserialize)]pub struct Read{id:i64}
fn destination(c:&Connection,user:&str)->Result<&'static str,Err>{
 let company:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM company_portal_accounts WHERE username=?1)",params![user],|r|r.get(0)).map_err(err)?;
 Ok(if company{"/company-portal"}else{"/portal"})
}
pub async fn read(State(db):State<Db>,Extension(actor):Extension<Principal>,Form(f):Form<Read>)->Result<Redirect,Err>{
 let c=db.lock().map_err(|_|bad())?;
 c.execute("UPDATE portal_notifications SET read_at=COALESCE(read_at,CURRENT_TIMESTAMP) WHERE id=?1 AND username=?2 AND EXISTS(SELECT 1 FROM staff_users WHERE username=?2 AND enabled=1)",params![f.id,actor.0]).map_err(err)?;
 Ok(Redirect::to(destination(&c,&actor.0)?))
}
pub async fn read_all(State(db):State<Db>,Extension(actor):Extension<Principal>)->Result<Redirect,Err>{
 let c=db.lock().map_err(|_|bad())?;
 c.execute("UPDATE portal_notifications SET read_at=CURRENT_TIMESTAMP WHERE username=?1 AND read_at IS NULL AND EXISTS(SELECT 1 FROM staff_users WHERE username=?1 AND enabled=1)",params![actor.0]).map_err(err)?;
 Ok(Redirect::to(destination(&c,&actor.0)?))
}
