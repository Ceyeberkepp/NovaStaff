use axum::{extract::{State,Form},response::Redirect};
use rusqlite::{Connection,params};
use serde::Deserialize;
use crate::{Db,Err,bad,err,escape,valid};
fn kind(k:&str)->bool{matches!(k,"Master service agreement"|"Staffing agreement"|"Statement of work"|"Other")}
pub fn init(c:&Connection)->rusqlite::Result<()>{
 c.execute_batch("CREATE TABLE IF NOT EXISTS contract_templates(id INTEGER PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('Master service agreement','Staffing agreement','Statement of work','Other')),body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 20000),version INTEGER NOT NULL CHECK(version>0),created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(name,version)); CREATE TABLE IF NOT EXISTS contract_template_drafts(contract_id INTEGER PRIMARY KEY REFERENCES contracts(id),template_id INTEGER NOT NULL REFERENCES contract_templates(id),body TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);")
}
pub fn render(c:&Connection,h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="contract-templates" class="workspace"><div class="eyebrow">CONTRACT MANAGEMENT</div><h2>Contract templates</h2><p>Store organization-approved text as versioned templates and create draft records. Templates are not legal advice or executed agreements. Review every draft before use.</p><form method="post" action="/contract-templates"><label>Template name <input name="name" maxlength="200" required></label><label>Type <select name="kind"><option>Master service agreement</option><option>Staffing agreement</option><option>Statement of work</option><option>Other</option></select></label><label>Approved source text <textarea name="body" maxlength="20000" required></textarea></label><button>Save new version</button></form><div class="tablewrap"><table><tr><th>ID</th><th>Name</th><th>Type</th><th>Version</th><th>Created UTC</th></tr>"#);
 h.push_str(&crate::rows(c,"SELECT CAST(id AS TEXT),name,kind,CAST(version AS TEXT),created_at FROM contract_templates ORDER BY name,version DESC").map_err(err)?.join(""));
 h.push_str(r#"</table></div><h3>Create contract draft</h3><form method="post" action="/contract-template-draft"><label>Template ID <input name="template_id" type="number" min="1" required></label><label>Company ID <input name="company_id" type="number" min="1" required></label><label>Contract title <input name="title" maxlength="200" required></label><button>Create draft</button></form><h3>Generated drafts</h3>"#);
 let mut q=c.prepare("SELECT d.contract_id,t.name,t.version,d.body,k.title,k.status FROM contract_template_drafts d JOIN contract_templates t ON t.id=d.template_id JOIN contracts k ON k.id=d.contract_id ORDER BY d.contract_id DESC LIMIT 50").map_err(err)?;
 let rows=q.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?))).map_err(err)?;
 for row in rows{let(id,name,v,body,title,status)=row.map_err(err)?;h.push_str(&format!("<details><summary>#{id} — {} · {} · {} v{v}</summary><pre style='white-space:pre-wrap;overflow-wrap:anywhere'>{}</pre></details>",escape(&title),escape(&status),escape(&name),escape(&body)));}
 h.push_str("</section>");Ok(())
}
#[derive(Deserialize)]pub struct Template{name:String,kind:String,body:String}
pub async fn save(State(db):State<Db>,Form(f):Form<Template>)->Result<Redirect,Err>{
 if !valid(&f.name,200)||!kind(&f.kind)||!valid(&f.body,20000){return Err(bad())}
 let c=db.lock().map_err(|_|bad())?;
 c.execute("INSERT INTO contract_templates(name,kind,body,version) SELECT ?1,?2,?3,COALESCE(MAX(version),0)+1 FROM contract_templates WHERE name=?1",params![f.name.trim(),f.kind,f.body]).map_err(err)?;
 Ok(Redirect::to("/#contract-templates"))
}
#[derive(Deserialize)]pub struct Draft{template_id:i64,company_id:i64,title:String}
pub async fn draft(State(db):State<Db>,Form(f):Form<Draft>)->Result<Redirect,Err>{
 if f.template_id<=0||f.company_id<=0||!valid(&f.title,200){return Err(bad())}
 let mut c=db.lock().map_err(|_|bad())?;let tx=c.transaction().map_err(err)?;
 let (kind,body):(String,String)=tx.query_row("SELECT kind,body FROM contract_templates WHERE id=?1",params![f.template_id],|r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|bad())?;
 tx.execute("INSERT INTO contracts(company_id,title,kind,reference,status,notes) VALUES(?1,?2,?3,'','Draft','Generated from versioned template; review required')",params![f.company_id,f.title.trim(),kind]).map_err(|_|bad())?;
 let id=tx.last_insert_rowid();
 tx.execute("INSERT INTO contract_template_drafts(contract_id,template_id,body) VALUES(?1,?2,?3)",params![id,f.template_id,body]).map_err(err)?;
 tx.commit().map_err(err)?;Ok(Redirect::to("/#contract-templates"))
}
#[cfg(test)]mod tests{use super::*;#[test]fn template_types(){assert!(kind("Statement of work"));assert!(!kind("Executed externally"));}}
