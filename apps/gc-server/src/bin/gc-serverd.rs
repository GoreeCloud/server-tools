#![forbid(unsafe_code)]
use gc_server_core::agent;
use std::{
    io::{self, Write},
    process::ExitCode,
};
fn main() -> ExitCode {
    let args: Result<Vec<_>, _> = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string())
        .collect();
    let (code,msg)=match args {
  Ok(a)=>match a.iter().map(String::as_str).collect::<Vec<_>>().as_slice(){
   ["contract"]=>(0,agent::contract()),
   ["serve",name,budget]=>result(agent::serve(name,budget)),
   ["request",name,action]=>result(agent::request(name,action)),
   ["--help"]|[] => (0,"gc-serverd contract | serve NAME BUDGET | request NAME ACTION\nBounded local preview, NAME = 32 lowercase hex characters, BUDGET = 1..32. No remote or mutating requests.".into()),
   _=>(2,r#"{"schema":1,"error":"invalid_agent_arguments"}"#.into()),
  },
  Err(_)=>(2,r#"{"schema":1,"error":"invalid_agent_arguments"}"#.into()),
 };
    if writeln!(io::stdout().lock(), "{msg}").is_err() {
        return ExitCode::from(1);
    }
    ExitCode::from(code)
}
fn result(r: Result<String, &'static str>) -> (u8, String) {
    match r {
        Ok(s) => (0, s),
        Err(e) => (
            if matches!(
                e,
                "invalid_agent_name" | "invalid_agent_budget" | "unsupported_request"
            ) {
                2
            } else {
                1
            },
            format!(r#"{{"schema":1,"error":"{e}"}}"#),
        ),
    }
}
