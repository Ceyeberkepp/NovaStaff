use crate::{Err,escape};
use chrono::{Utc,DateTime};
fn parse(s:&str)->Option<(DateTime<Utc>,u64)>{
 let mut lines=s.lines();
 let timestamp=DateTime::from_timestamp(lines.next()?.parse::<i64>().ok()?,0)?;
 let bytes=lines.next()?.parse::<u64>().ok()?;
 if lines.next().is_some()||bytes==0{return None}
 Some((timestamp,bytes))
}
pub fn render(h:&mut String)->Result<(),Err>{
 h.push_str(r#"<section id="backup-administration" class="workspace"><div class="eyebrow">SYSTEM ADMINISTRATION</div><h2>Backup administration</h2><p>Read-only status from the backup service. Backup archives and private keys are never exposed to the web application.</p>"#);
 let status=std::fs::read_to_string("/var/lib/novastaff-backup-status/latest").ok().and_then(|v|parse(&v));
 match status{
 Some((stamp,bytes))=>{
 let elapsed=Utc::now().signed_duration_since(stamp).num_seconds();
 let state=if elapsed<0{"Clock mismatch"}else if elapsed>36*3600{"Last verified backup older than 36 hours"}else{"Recent verified backup"};
 h.push_str(&format!("<p class='tag'>{}</p><table><tr><th>Last verified backup UTC</th><td>{}</td></tr><tr><th>Archive size</th><td>{:.2} MiB</td></tr></table>",escape(state),escape(&stamp.to_rfc3339()),bytes as f64/1048576.0));
 },
 None=>h.push_str("<p class='note'>No valid backup status reported. Check the backup service on the server.</p>")
 }
 h.push_str("<p>Status describes the last published successful backup, not current archive existence, latest job outcome, remote replication or timer state. Run manual verification and recovery drills from the server.</p></section>");Ok(())
}
#[cfg(test)]mod tests{use super::*;#[test]fn parse_status(){assert_eq!(parse("1700000000\n1024\n").unwrap().1,1024);assert!(parse("bad\n1024").is_none());assert!(parse("1700000000\n0").is_none());assert!(parse("1700000000\n1024\nextra").is_none());}}
