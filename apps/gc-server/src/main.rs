#![forbid(unsafe_code)]
use std::io::{self, Write};
use std::process::ExitCode;
const HELP: &str = "GoreeCloud Server Tools — local preview\n\nUsage: gc-server <command>\n  status             Local software status (JSON)\n  attention          What needs attention now, most urgent first\n  doctor             Check local snapshot prerequisites (JSON)\n  host snapshot      Bounded kernel resource snapshot (JSON)\n  host restart-check Restart evidence and what a restart would erase\n  health check       Pulse resource assessment (JSON)\n  network inspect    NetScope aggregate counters (JSON)\n  storage inspect    StorageCore root capacity (JSON)\n  service cgroups    Native direct service cgroup evidence\n  service inspect    ServiceFlow unit counts (JSON)\n  service failures   Failed units by name\n  service timers     Scheduled jobs that are late, stuck or failing\n  logs inspect       LogStream journal sample (JSON)\n  diagnose           InfraSense evidence report (JSON)\n  preflight check    Maintenance readiness (JSON)\n  proof capture      Unsigned integrity receipt (JSON)\n  task init DIR      Initialize empty private queue\n  task list DIR      List durable jobs\n  task submit DIR KIND  Queue snapshot or diagnose\n  task cancel DIR ID    Cancel queued job\n  task run-next DIR     Run one allowlisted diagnostic\n  task recover DIR      Mark abandoned work interrupted\n  history init DIR   Initialize private evidence store\n  history capture DIR Capture historical snapshot\n  history list DIR   List verified records\n  history verify DIR Verify stored digests\n  history compare DIR A B  Compare ordered records\n  history drift DIR A B  Assess resource-shape changes\n  history forecast DIR  Conditional root capacity estimate\n  history recover DIR Discard uncommitted stage\n  config init DIR    Initialize private storage policy\n  config inspect DIR Inspect policy and digest\n  config assess DIR  Assess root capacity with explicit policy\n  config checkpoint DIR  Create one verified baseline\n  config diff DIR    Compare policy against baseline\n  config set DIR WARN CRIT DIGEST  Guarded policy update\n  config recover DIR Discard uncommitted policy stage\n  config restore-copy DIR  Recover baseline into new file\n  recovery verify DIR Verify local policy checkpoint and copy\n  repair plan        Advisory-only evidence-bound recommendations\n  endpoint check FAMILY PORT  Single loopback TCP probe\n  integration contract  Local interoperability contract\n  security audit     Selected local kernel controls (JSON)\n  container inspect  Current visible cgroup v2 resource evidence\n  update native      Native committed dpkg status summary\n  update inspect     Offline dpkg package-state summary\n  data inspect DIR   Offline SQLite copy header checks\n  fleet init DIR     Initialize private candidate registry\n  fleet stage DIR SLOT  Stage local resource observation\n  fleet list DIR     Inspect candidate and retired slots\n  fleet retire DIR SLOT DIGEST  Mark candidate retired locally\n  resource memory    Native memory and swap summary\n  process summary    Native scheduler and cumulative counters\n  network sockets    Native aggregate TCP/UDP socket counters\n  tool matrix        Scoped replacement coverage\n  resource pressure  Native CPU memory and I/O stall evidence\n  resource cpu-sample  Native interval CPU counters\n  storage performance  Native anonymous block-row performance\n  storage io-sample  Native block-row interval counters\n  storage mounts     Native mount namespace summary\n  storage native     Native root filesystem capacity\n  storage growth DIR  Observed change from private tier history\n  process resources  Native aggregate process memory and CPU ticks\n  process inventory  Native visible process-state summary\n  network rate       Native network interval counters\n  task schedule-set DIR KIND SECONDS  Configure one rule per kind\n  task schedule-status DIR  Inspect rule\n  task schedule-tick DIR  Enqueue at most one due job\n  task schedule-stop DIR [KIND]  Remove rule(s), retain jobs\n  task capacity DIR  Inspect remaining queue capacity\n  task checkpoint DIR  Preserve exact current queue copy\n  task rollover-plan DIR  Inspect terminal queue seal eligibility\n  task seal DIR DIGEST  Archive and seal terminal queue\n  task archive-inspect DIR  Verify sealed queue archive\n  task successor DIR DIGEST  Create one fresh child queue\n  task lineage DIR  Verify forward queue lineage\n  task successor-recover DIR DIGEST  Resume safe empty successor\n  capability list    Available local capability contracts (JSON)\n  --help             Show help\n  --version          Show version\n\nNo remote or host-mutating commands; task, history, config and fleet commands write only explicitly selected private state. No agent is started.";

fn run(args: &[String]) -> (u8, String, bool) {
    use gc_server_core::{capability_json, snapshot, SCHEMA};
    let parts: Vec<&str> = args.iter().map(String::as_str).collect();
    match parts.as_slice() {
        [] | ["--help"] | ["-h"] => (0, HELP.into(), false),
        ["--version"] | ["-V"] => (0, format!("gc-server {}",env!("CARGO_PKG_VERSION")),false),
        ["status"] => (0, format!(r#"{{"schema":{},"version":"{}","mode":"standalone_preview","os":"{}","arch":"{}","agent":"local_preview_available_not_checked","mesh":"not_qualified"}}"#, SCHEMA,env!("CARGO_PKG_VERSION"),std::env::consts::OS,std::env::consts::ARCH),false),
        ["capability","list"] => (0,capability_json(),false),
        ["health","check"] => match gc_server_core::diagnostics::health() {
            Some(h) => (0,h.json(),false),
            None => (1,r#"{"schema":1,"error":"health_unavailable"}"#.into(),false),
        },
        ["network","inspect"] => match gc_server_core::diagnostics::network() {
            Some(n) => (0,n.json(),false),
            None => (1,r#"{"schema":1,"error":"network_unavailable"}"#.into(),false),
        },
        ["storage","inspect"] => match gc_server_core::admin::storage() {
            Some(s) => (0,s.json(),false),
            None => (1,r#"{"schema":1,"error":"storage_unavailable"}"#.into(),false),
        },
        ["service","cgroups"] => match gc_server_core::service_cgroups::inspect(){
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"service_cgroups_unavailable"}"#.into(),false),
        },
        ["service","inspect"] => match gc_server_core::admin::services() {
            Some(s) => (0,s.json(),false),
            None => (1,r#"{"schema":1,"error":"service_unavailable"}"#.into(),false),
        },
        ["service","failures"] => match gc_server_core::units::failures() {
            Some(v) => (0,v,false),
            None => (1,r#"{"schema":1,"error":"service_failures_unavailable"}"#.into(),false),
        },
        ["service","timers"] => match gc_server_core::units::timers() {
            Some(v) => (0,v,false),
            None => (1,r#"{"schema":1,"error":"service_timers_unavailable"}"#.into(),false),
        },
        ["host","restart-check"] => match gc_server_core::restart::check() {
            Some(v) => (0,v,false),
            None => (1,r#"{"schema":1,"error":"restart_check_unavailable"}"#.into(),false),
        },
        ["attention"] => (0,gc_server_core::attention::report(),false),
        ["logs","inspect"] => match gc_server_core::evidence::journal() {
            Some(j) => (0,j.json(),false),
            None => (1,r#"{"schema":1,"error":"journal_unavailable"}"#.into(),false),
        },
        ["diagnose"] => (0,gc_server_core::evidence::report(),false),
        ["preflight","check"] => match gc_server_core::readiness::preflight() {
            Some(p) => (0,p,false),
            None => (1,r#"{"schema":1,"error":"preflight_unavailable"}"#.into(),false),
        },
        ["proof","capture"] => match gc_server_core::readiness::receipt() {
            Some(p) => (0,p,false),
            None => (1,r#"{"schema":1,"error":"proof_unavailable"}"#.into(),false),
        },
        ["task", rest @ ..] => match gc_server_core::tasks::execute(rest) {
            Ok(value) => (0,value,false),
            Err(e) => (if matches!(e,"invalid_task_arguments"|"invalid_task_kind"|"invalid_task_id"|"invalid_schedule_interval"|"invalid_queue_digest"){2}else{1},format!(r#"{{"schema":1,"error":"{e}"}}"#),false),
        },
        ["history", rest @ ..] => match gc_server_core::history::execute(rest) {
            Ok(value) => (0,value,false),
            Err(e) => (if matches!(e,"invalid_history_arguments"|"invalid_history_id"|"invalid_history_order"){2}else{1},format!(r#"{{"schema":1,"error":"{e}"}}"#),false),
        },
        ["config", rest @ ..] => match gc_server_core::config::execute(rest) {
            Ok(value) => (0,value,false),
            Err(e) => (if matches!(e,"invalid_config_arguments"|"invalid_policy_threshold"|"invalid_expected_digest"){2}else{1},format!(r#"{{"schema":1,"error":"{e}"}}"#),false),
        },
        ["recovery","verify",path] => match gc_server_core::config::recovery_verify(path) {
            Ok(value) => (0,value,false),
            Err(e) => (1,format!(r#"{{"schema":1,"error":"{e}"}}"#),false),
        },
        ["repair","plan"] => match gc_server_core::repair::plan(){
            Some(value)=>(0,value,false),
            None=>(1,r#"{"schema":1,"error":"repair_plan_unavailable"}"#.into(),false),
        },
        ["endpoint","check",family,port] => match gc_server_core::endpoint::check(family,port) {
            Ok(value) => (0,value,false),
            Err(e) => (2,format!(r#"{{"schema":1,"error":"{e}"}}"#),false),
        },
        ["integration","contract"] => (0,gc_server_core::cross::contract(),false),
        ["security","audit"] => (0,gc_server_core::security::audit(),false),
        ["container","inspect"] => match gc_server_core::containers::inspect(){
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"cgroup_unavailable"}"#.into(),false),
        },
        ["update","native"] => match gc_server_core::updates::native(){
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"native_package_state_unavailable"}"#.into(),false),
        },
        ["update","inspect"] => match gc_server_core::updates::inspect(){
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"package_state_unavailable"}"#.into(),false),
        },
        ["data","inspect",path] => match gc_server_core::data::inspect(path){
            Ok(v)=>(0,v,false),
            Err(e)=>(1,format!(r#"{{"schema":1,"error":"{e}"}}"#),false),
        },
        ["fleet",rest @ ..] => match gc_server_core::fleet::execute(rest){
            Ok(v)=>(0,v,false),
            Err(e)=>(if matches!(e,"invalid_fleet_arguments"|"invalid_fleet_slot"|"invalid_fleet_digest"){2}else{1},format!(r#"{{"schema":1,"error":"{e}"}}"#),false),
        },
        ["resource","memory"] => match gc_server_core::native::memory(){
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"memory_unavailable"}"#.into(),false),
        },
        ["process","summary"] => match gc_server_core::native::processes(){
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"process_summary_unavailable"}"#.into(),false),
        },
        ["network","sockets"] => match gc_server_core::native::sockets(){
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"socket_summary_unavailable"}"#.into(),false),
        },
        ["tool","matrix"] => (0,gc_server_core::native::matrix(),false),
        ["resource","pressure"] => match gc_server_core::sampling::pressure_sample() {
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"pressure_sample_unavailable"}"#.into(),false),
        },
        ["resource","cpu-sample"] => match gc_server_core::sampling::cpu_sample() {
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"cpu_sample_unavailable"}"#.into(),false),
        },
        ["storage","performance"] => match gc_server_core::sampling::disk_performance() {
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"disk_performance_unavailable"}"#.into(),false),
        },
        ["storage","io-sample"] => match gc_server_core::sampling::disk_sample() {
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"disk_sample_unavailable"}"#.into(),false),
        },
        ["storage","mounts"] => match gc_server_core::sampling::mount_summary() {
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"mount_summary_unavailable"}"#.into(),false),
        },
        ["storage","native"] => match gc_server_core::filesystem::inspect(){
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"native_storage_unavailable"}"#.into(),false),
        },
        ["storage","growth",path] => match gc_server_core::history::storage_growth(path) {
            Ok(value) => (0,value,false),
            Err(e) => (1,format!(r#"{{"schema":1,"error":"{e}"}}"#),false),
        },
        ["process","resources"] => match gc_server_core::process_inventory::resources(){
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"process_resources_unavailable"}"#.into(),false),
        },
        ["process","inventory"] => match gc_server_core::process_inventory::inspect(){
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"process_inventory_unavailable"}"#.into(),false),
        },
        ["network","rate"] => match gc_server_core::sampling::network_sample(){
            Some(v)=>(0,v,false),
            None=>(1,r#"{"schema":1,"error":"network_rate_unavailable"}"#.into(),false),
        },
        ["doctor"] => match snapshot() {
            Ok(_) => (0,r#"{"schema":1,"snapshot_ready":true,"scope":"local_kernel_view","agent_ready":false}"#.into(),false),
            Err(_) => (1,r#"{"schema":1,"snapshot_ready":false,"error":"snapshot_unavailable","agent_ready":false}"#.into(),false),
        },
        ["host","snapshot"] => match snapshot() {
            Ok(s) => (0,s.json(),false),
            Err(_) => (1,r#"{"schema":1,"error":"snapshot_unavailable"}"#.into(),false),
        },
        _ => (2,"Invalid or unsupported command. Run gc-server --help.".into(),true),
    }
}

fn main() -> ExitCode {
    let args: Result<Vec<_>, _> = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string())
        .collect();
    let (code, message, err) = match args {
        Ok(args) => run(&args),
        Err(_) => (2, "Invalid command encoding.".into(), true),
    };
    let result = if err {
        writeln!(io::stderr().lock(), "{message}")
    } else {
        writeln!(io::stdout().lock(), "{message}")
    };
    if result.is_err() {
        return ExitCode::from(1);
    }
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn status_is_not_agent() {
        let (code, msg, _) = run(&["status".into()]);
        assert_eq!(code, 0);
        assert!(msg.contains("local_preview_available_not_checked"));
    }
    #[test]
    fn deny_unimplemented_mutation() {
        let (code, msg, err) = run(&["service".into(), "restart".into(), "private-example".into()]);
        assert_eq!(code, 2);
        assert!(err);
        assert!(!msg.contains("private-example"));
    }
    #[test]
    fn deny_extra_argument() {
        assert_eq!(run(&["status".into(), "--remote".into()]).0, 2);
    }
    #[test]
    fn discovery() {
        assert!(run(&["capability".into(), "list".into()])
            .1
            .contains("server.host.snapshot"));
    }
}
