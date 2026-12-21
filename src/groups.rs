use axum::{extract::{State,Form},response::Redirect,Extension};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,valid,rows};
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS permission_groups(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE,description TEXT NOT NULL); CREATE TABLE IF NOT EXISTS group_permissions(group_id INTEGER NOT NULL REFERENCES permission_groups(id) ON DELETE CASCADE,permission TEXT NOT NULL CHECK(permission IN ('recruitment_read','finance_read','recruitment_write','finance_write')),PRIMARY KEY(group_id,permission)); CREATE TABLE IF NOT EXISTS group_members(group_id INTEGER NOT NULL REFERENCES permission_groups(id) ON DELETE CASCADE,username TEXT NOT NULL REFERENCES staff_users(username),PRIMARY KEY(group_id,username));")
}
pub fn permission(path:&str)->Option<&'static str>{
 match path{
 "/staff/recruitment"=>Some("recruitment_read"),
 "/staff/finance"|"/invoice-print"=>Some("finance_read"),
 "/companies"|"/jobs"|"/candidates"|"/submissions"|"/stage"|"/companyprofiles"|"/candidateprofiles"|"/jobdetails"=>Some("recruitment_write"),
 "/invoicedrafts"|"/issueinvoice"|"/invoicepayment"|"/expenses"|"/laborcost"=>Some("finance_write"),
 _=>None}
}
pub fn allowed(c:&Connection,user:&str,path:&str)->bool{
 let Some(p)=permission(path) else{return false};
 c.query_row("SELECT EXISTS(SELECT 1 FROM group_members m JOIN group_permissions p ON p.group_id=m.group_id JOIN staff_users u ON u.username=m.username WHERE m.username=?1 AND u.enabled=1 AND p.permission=?2)",params![user,p],|r|r.get::<_,bool>(0)).unwrap_or(false)
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="groups" class="workspace"><div class="eyebrow">ACCESS MANAGEMENT</div><h2>Permission groups</h2><p>Assign additional permissions to named staff. Existing fixed-role access is preserved. Groups cannot grant administrator access, payroll exports, or document vault access.</p><form method="post" action="/groups"><label>Group name <input name="name" maxlength="100" required></label><label>Description <input name="description" maxlength="500"></label><button>Create group</button></form><form method="post" action="/group-permissions"><label>Group ID <input name="id" type="number" min="1" required></label><label>Permission <select name="permission"><option value="recruitment_read">Recruitment read</option><option value="recruitment_write">Recruitment write</option><option value="finance_read">Finance read</option><option value="finance_write">Finance write</option></select></label><label>Action <select name="action"><option>Grant</option><option>Revoke</option></select></label><button>Save permission</button></form><form method="post" action="/group-members"><label>Group ID <input name="id" type="number" min="1" required></label><label>Username <input name="username" maxlength="64" required></label><label>Action <select name="action"><option>Add</option><option>Remove</option></select></label><button>Save membership</button></form><div class="tablewrap"><table><thead><tr><th>ID</th><th>Group</th><th>Description</th><th>Permissions</th><th>Members</th></tr></thead><tbody>"#);
 h.push_str(&rows(c,"SELECT CAST(g.id AS TEXT),g.name,g.description,COALESCE((SELECT group_concat(permission,', ') FROM group_permissions WHERE group_id=g.id),''),COALESCE((SELECT group_concat(username,', ') FROM group_members WHERE group_id=g.id),'') FROM permission_groups g ORDER BY g.name").map_err(err)?.join(""));
 h.push_str("</tbody></table></div></section>");Ok(())
}
#[derive(Deserialize)]pub struct Group{name:String,description:String}
pub async fn create(State(db):State<Db>,Extension(actor):Extension<crate::admin_settings::AdminActor>,Form(f):Form<Group>)->Result<Redirect,Err>{
 if !valid(&f.name,100)||f.description.len()>500{return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;tx.execute("INSERT INTO permission_groups(name,description) VALUES(?1,?2)",params![f.name.trim(),f.description.trim()]).map_err(|_|bad())?;crate::admin_settings::record(&tx,&actor,"Created permission group",f.name.trim()).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#groups"))
}
#[derive(Deserialize)]pub struct Grant{id:i64,permission:String,action:String}
pub async fn grant(State(db):State<Db>,Extension(actor):Extension<crate::admin_settings::AdminActor>,Form(f):Form<Grant>)->Result<Redirect,Err>{
 if !matches!(f.permission.as_str(),"recruitment_read"|"recruitment_write"|"finance_read"|"finance_write"){return Err(bad())}
 let sql=match f.action.as_str(){"Grant"=>"INSERT INTO group_permissions(group_id,permission) VALUES(?1,?2)","Revoke"=>"DELETE FROM group_permissions WHERE group_id=?1 AND permission=?2",_=>return Err(bad())};
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;if tx.execute(sql,params![f.id,f.permission]).map_err(|_|bad())?!=1{return Err(bad())}crate::admin_settings::record(&tx,&actor,if f.action=="Grant"{"Granted group permission"}else{"Revoked group permission"},&format!("Group #{}: {}",f.id,f.permission)).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#groups"))
}
#[derive(Deserialize)]pub struct Member{id:i64,username:String,action:String}
pub async fn member(State(db):State<Db>,Extension(actor):Extension<crate::admin_settings::AdminActor>,Form(f):Form<Member>)->Result<Redirect,Err>{
 let user=f.username.trim().to_ascii_lowercase();if !crate::staff_name(&user){return Err(bad())}
 let sql=match f.action.as_str(){"Add"=>"INSERT INTO group_members(group_id,username) SELECT ?1,username FROM staff_users WHERE username=?2 AND enabled=1","Remove"=>"DELETE FROM group_members WHERE group_id=?1 AND username=?2",_=>return Err(bad())};
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;if tx.execute(sql,params![f.id,user]).map_err(|_|bad())?!=1{return Err(bad())}crate::admin_settings::record(&tx,&actor,if f.action=="Add"{"Added group member"}else{"Removed group member"},&format!("Group #{}: {}",f.id,user)).map_err(err)?;tx.commit().map_err(err)?;Ok(Redirect::to("/#groups"))
}
#[cfg(test)]mod tests{use super::*;#[test]fn deny_sensitive_routes(){assert_eq!(permission("/staffreset"),None);assert_eq!(permission("/documents/1"),None);assert_eq!(permission("/payroll-export/1"),None);assert_eq!(permission("/invoice-print"),Some("finance_read"));}}
