use axum::{extract::{State,Form,Extension},response::{Html,Redirect},http::StatusCode};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,escape};
#[derive(Clone)]pub struct Principal(pub String);
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS portal_accounts(username TEXT PRIMARY KEY REFERENCES staff_users(username),candidate_id INTEGER NOT NULL REFERENCES candidates(id),kind TEXT NOT NULL CHECK(kind IN ('Candidate','Worker'))); CREATE TABLE IF NOT EXISTS portal_job_posts(job_id INTEGER PRIMARY KEY REFERENCES jobs(id),published INTEGER NOT NULL CHECK(published IN (0,1)),updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP); CREATE TABLE IF NOT EXISTS portal_time_access(placement_id INTEGER PRIMARY KEY REFERENCES placements(id),enabled INTEGER NOT NULL CHECK(enabled IN (0,1))); ")
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="portals" class="workspace"><div class="eyebrow">SELF SERVICE</div><h2>Candidate and worker accounts</h2><p>Create a separate portal account linked to one candidate. Portal accounts have no staff privileges and require MFA enrollment before accessing records.</p><form method="post" action="/portal-accounts"><label>Candidate ID <input name="candidate_id" type="number" min="1" required></label><label>Username <input name="username" maxlength="64" required></label><label>Initial password <input name="password" type="password" minlength="12" maxlength="72" required autocomplete="new-password"></label><label>Portal <select name="kind"><option>Candidate</option><option>Worker</option></select></label><button>Create portal account</button></form><div class="tablewrap"><table><thead><tr><th>Username</th><th>Candidate</th><th>Portal</th><th>Status</th></tr></thead><tbody>"#);
 h.push_str(&crate::rows(c,"SELECT p.username,c.name,p.kind,CASE u.enabled WHEN 1 THEN 'Enabled' ELSE 'Disabled' END FROM portal_accounts p JOIN candidates c ON c.id=p.candidate_id JOIN staff_users u ON u.username=p.username ORDER BY p.username").map_err(err)?.join(""));
 h.push_str(r#"</tbody></table></div><h2>Portal publishing and worker access</h2><form method="post" action="/portal-publish"><label>Job ID <input name="id" type="number" min="1" required></label><label>Visibility <select name="enabled"><option value="1">Publish</option><option value="0">Unpublish</option></select></label><button>Save visibility</button></form><form method="post" action="/portal-time-access"><label>Placement ID <input name="id" type="number" min="1" required></label><label>Self-service entry <select name="enabled"><option value="1">Enable</option><option value="0">Disable</option></select></label><button>Save access</button></form></section>"#);Ok(())
}
#[derive(Deserialize)]pub struct Create{candidate_id:i64,username:String,password:String,kind:String}
pub async fn create(State(db):State<Db>,Form(f):Form<Create>)->Result<Redirect,Err>{
 let user=f.username.trim().to_ascii_lowercase();
 if !crate::staff_name(&user)||!(12..=72).contains(&f.password.len())||!matches!(f.kind.as_str(),"Candidate"|"Worker"){return Err(bad())}
 let hash=tokio::task::spawn_blocking(move||bcrypt::hash(f.password,12)).await.map_err(|_|bad())?.map_err(|_|bad())?;
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 tx.execute("INSERT INTO staff_users(username,password_hash,role) VALUES(?1,?2,'Recruiter')",params![user,hash]).map_err(|_|bad())?;
 tx.execute("INSERT INTO portal_accounts(username,candidate_id,kind) VALUES(?1,?2,?3)",params![user,f.candidate_id,f.kind]).map_err(|_|bad())?;
 tx.execute("INSERT INTO mfa_reenroll(username) VALUES(?1)",params![user]).map_err(err)?;
 tx.commit().map_err(err)?;Ok(Redirect::to("/#portals"))
}
fn account(c:&Connection,user:&str)->Result<(i64,String),Err>{
 c.query_row("SELECT p.candidate_id,p.kind FROM portal_accounts p JOIN staff_users u ON u.username=p.username WHERE p.username=?1 AND u.enabled=1",params![user],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|(StatusCode::FORBIDDEN,"Portal account required".into()))
}
pub async fn home(State(db):State<Db>,Extension(actor):Extension<Principal>)->Result<Html<String>,Err>{
 let c=db.lock().map_err(|_|bad())?;let(id,kind)=account(&c,&actor.0)?;
 let(name,skills):(String,String)=c.query_row("SELECT name,skills FROM candidates WHERE id=?1",params![id],|r|Ok((r.get(0)?,r.get(1)?))).map_err(err)?;
 let mut h=format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NovaStaff portal</title><style>body{{font:15px system-ui;background:#f5f7fa;color:#182536;max-width:900px;margin:32px auto;padding:20px}}section{{background:white;padding:24px;margin:20px 0;border-radius:12px}}table{{width:100%;border-collapse:collapse}}td,th{{padding:10px;text-align:left;border-bottom:1px solid #ddd}}input,button{{padding:10px;font:inherit}}button{{background:#27639b;color:white;border:0;border-radius:6px}}</style></head><body><img src="/assets/brand/logo-light.svg" width="220" alt="NovaStaff"><h1>{} portal</h1><p>Welcome, {}.</p><form method="post" action="/logout"><button>Sign out</button></form><p><a href="/password">Change password</a> · <a href="/mfa">MFA</a> · <a href="/signing">Sign documents</a></p><section><h2>My profile</h2><p>Skills: {}</p><form method="post" action="/portal/profile"><label>Update skills <input name="skills" maxlength="1000" value="{}"></label><button>Save</button></form></section><section><h2>My applications</h2><table><tr><th>Role</th><th>State</th><th>Status</th></tr>"#,escape(&kind),escape(&name),escape(&skills),escape(&skills));
 let mut q=c.prepare("SELECT j.title,j.state,s.stage FROM submissions s JOIN jobs j ON j.id=s.job_id WHERE s.candidate_id=?1 ORDER BY s.id DESC").map_err(err)?;
 let list=q.query_map(params![id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).map_err(err)?;
 for row in list{let(t,state,stage)=row.map_err(err)?;h.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td></tr>",escape(&t),escape(&state),escape(&stage)));}
 h.push_str("</table></section>");
 if kind=="Candidate"{
 h.push_str("<section><h2>Published opportunities</h2>");
 let mut q=c.prepare("SELECT j.id,j.title,j.state,j.model FROM portal_job_posts p JOIN jobs j ON j.id=p.job_id WHERE p.published=1 AND NOT EXISTS(SELECT 1 FROM submissions s WHERE s.job_id=j.id AND s.candidate_id=?1) ORDER BY j.id DESC").map_err(err)?;
 let list=q.query_map(params![id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?))).map_err(err)?;
 for row in list{let(job,title,state,model)=row.map_err(err)?;h.push_str(&format!("<form method='post' action='/portal/apply'><p>{} · {} · {}</p><input type='hidden' name='job_id' value='{job}'><button>Apply</button></form>",escape(&title),escape(&state),escape(&model)));}h.push_str("</section>");
 }
 if kind=="Worker"{
 h.push_str("<section><h2>Submit time for review</h2><form method='post' action='/portal/time'><label>Placement <select name='placement_id' required><option value=''>Select</option>");
 let mut q=c.prepare("SELECT p.id,j.title FROM placements p JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id JOIN job_details d ON d.job_id=j.id JOIN onboarding o ON o.placement_id=p.id JOIN portal_time_access a ON a.placement_id=p.id WHERE s.candidate_id=?1 AND a.enabled=1 AND o.review_status='Evidence recorded' AND j.model!='Direct hire'").map_err(err)?;
 let list=q.query_map(params![id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?))).map_err(err)?;
 for row in list{let(p,title)=row.map_err(err)?;h.push_str(&format!("<option value='{p}'>{}</option>",escape(&title)));}
 h.push_str("</select></label><label> Date <input type='date' name='work_date' required></label><label> Minutes <input type='number' name='minutes' min='1' max='1440' required></label><button>Submit</button></form><p>Time entry does not authorize work or approve payment.</p></section>");
 h.push_str("<section><h2>My timesheets</h2><table><tr><th>Date</th><th>Minutes</th><th>Status</th></tr>");
 let mut q=c.prepare("SELECT t.work_date,t.minutes,t.status FROM timesheets t JOIN placements p ON p.id=t.placement_id JOIN submissions s ON s.id=p.submission_id WHERE s.candidate_id=?1 ORDER BY t.work_date DESC").map_err(err)?;
 let list=q.query_map(params![id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?))).map_err(err)?;
 for row in list{let(d,m,s)=row.map_err(err)?;h.push_str(&format!("<tr><td>{}</td><td>{m}</td><td>{}</td></tr>",escape(&d),escape(&s)));}h.push_str("</table></section>");
 }
 crate::interviews::candidate_view(&c,id,&mut h)?;
 crate::notifications::render(&c,&actor.0,&mut h)?;
 h.push_str("</body></html>");Ok(Html(h))
}
#[derive(Deserialize)]pub struct Profile{skills:String}
pub async fn profile(State(db):State<Db>,Extension(actor):Extension<Principal>,Form(f):Form<Profile>)->Result<Redirect,Err>{
 if f.skills.len()>1000{return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;let(id,_)=account(&c,&actor.0)?;
 if c.execute("UPDATE candidates SET skills=?1 WHERE id=?2",params![f.skills.trim(),id]).map_err(err)?!=1{return Err(bad())}
 Ok(Redirect::to("/portal"))
}

#[derive(Deserialize)]pub struct Toggle{id:i64,enabled:i64}
pub async fn publish(State(db):State<Db>,Form(f):Form<Toggle>)->Result<Redirect,Err>{
 if !matches!(f.enabled,0|1){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 c.execute("INSERT INTO portal_job_posts(job_id,published) VALUES(?1,?2) ON CONFLICT(job_id) DO UPDATE SET published=excluded.published,updated_at=CURRENT_TIMESTAMP",params![f.id,f.enabled]).map_err(|_|bad())?;Ok(Redirect::to("/#portals"))
}
pub async fn time_access(State(db):State<Db>,Form(f):Form<Toggle>)->Result<Redirect,Err>{
 if !matches!(f.enabled,0|1){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 if c.execute("INSERT INTO portal_time_access(placement_id,enabled) SELECT p.id,?2 FROM placements p JOIN onboarding o ON o.placement_id=p.id WHERE p.id=?1 AND (?2=0 OR o.review_status='Evidence recorded') ON CONFLICT(placement_id) DO UPDATE SET enabled=excluded.enabled",params![f.id,f.enabled]).map_err(|_|bad())?!=1{return Err(bad())}
 Ok(Redirect::to("/#portals"))
}
#[derive(Deserialize)]pub struct Apply{job_id:i64}
pub async fn apply(State(db):State<Db>,Extension(actor):Extension<Principal>,Form(f):Form<Apply>)->Result<Redirect,Err>{
 let c=db.lock().map_err(|_|bad())?;let(id,kind)=account(&c,&actor.0)?;
 if kind!="Candidate"{return Err((StatusCode::FORBIDDEN,"Candidate account required".into()))}
 if c.execute("INSERT INTO submissions(job_id,candidate_id) SELECT job_id,?2 FROM portal_job_posts WHERE job_id=?1 AND published=1",params![f.job_id,id]).map_err(|_|bad())?!=1{return Err(bad())}Ok(Redirect::to("/portal"))
}
#[derive(Deserialize)]pub struct Time{placement_id:i64,work_date:String,minutes:i64}
pub async fn time(State(db):State<Db>,Extension(actor):Extension<Principal>,Form(f):Form<Time>)->Result<Redirect,Err>{
 if !crate::valid_date(&f.work_date)||!(1..=1440).contains(&f.minutes){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;let(id,kind)=account(&c,&actor.0)?;
 if kind!="Worker"{return Err((StatusCode::FORBIDDEN,"Worker account required".into()))}
 if c.execute("INSERT INTO timesheets(placement_id,work_date,minutes,bill_cents) SELECT p.id,?2,?3,d.bill_cents FROM placements p JOIN submissions s ON s.id=p.submission_id JOIN jobs j ON j.id=s.job_id JOIN job_details d ON d.job_id=j.id JOIN onboarding o ON o.placement_id=p.id JOIN portal_time_access a ON a.placement_id=p.id WHERE p.id=?1 AND s.candidate_id=?4 AND a.enabled=1 AND o.review_status='Evidence recorded' AND j.model!='Direct hire' AND ?2<=date('now')",params![f.placement_id,f.work_date,f.minutes,id]).map_err(|_|bad())?!=1{return Err(bad())}
 Ok(Redirect::to("/portal"))
}
