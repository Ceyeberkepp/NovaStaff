use crate::escape;
fn valid_commit(s:&str)->bool{s.len()==40&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn parse(s:&str)->Option<(&str,&str,chrono::DateTime<chrono::Utc>)>{
 let mut lines=s.lines();let state=lines.next()?;let commit=lines.next()?;
 let stamp=chrono::DateTime::from_timestamp(lines.next()?.parse::<i64>().ok()?,0)?;
 if lines.next().is_some()||!matches!(state,"passed"|"failed"|"rollback")||!valid_commit(commit){return None}
 Some((state,commit,stamp))
}
pub fn render(h:&mut String){
 h.push_str(r#"<section id="software-updates" class="workspace"><div class="eyebrow">SYSTEM ADMINISTRATION</div><h2>Software updates</h2><p>Read-only deployment status. Updates and rollback require an authorized server administrator and a maintenance window.</p>"#);
 h.push_str(&format!("<p>Application package version: {}</p>",escape(env!("CARGO_PKG_VERSION"))));
 let status=std::fs::read_to_string("/var/lib/novastaff-update-status/latest").ok();
 match status.as_deref().and_then(parse){
 Some((state,commit,stamp))=>{
 let label=match state{"passed"=>"Update passed local health checks","failed"=>"Update failed; recovery required",_=>"Rollback passed local health checks"};
 h.push_str(&format!("<table><tr><th>Last recorded outcome</th><td>{}</td></tr><tr><th>Update target commit</th><td>{}</td></tr><tr><th>Recorded UTC</th><td>{}</td></tr></table>",escape(label),escape(commit),escape(&stamp.to_rfc3339())));
 },
 None=>h.push_str("<p class='note'>No deployment status has been published yet.</p>")
 }
 h.push_str("<p>Target commit is not proof of the currently running binary after rollback. Remote release availability and checkpoint integrity are not checked here. No credentials or checkpoint contents are exposed.</p></section>");
}
#[cfg(test)]mod tests{use super::*;#[test]fn status_validation(){let h="a".repeat(40);assert!(parse(&format!("passed\n{h}\n1700000000\n")).is_some());assert!(parse(&format!("unknown\n{h}\n1700000000\n")).is_none());assert!(parse("passed\nbad\n1700000000\n").is_none());}}
