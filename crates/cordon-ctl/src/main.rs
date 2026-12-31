use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(name = "cordon-ctl", about = "Operator CLI for Cordon host authority")]
struct Cli {
    /// Admin API base URL of cordon-host
    #[arg(long, env = "CORDON_ADMIN", default_value = "http://127.0.0.1:9400")]
    admin: String,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Show all workloads, incarnations, epochs, and revoked points
    Status,
    /// Atomically promote an attested incarnation to the next monotonic epoch
    Promote { machine_id: String },
    /// Permanently revoke a machine incarnation or an entire Point lineage subtree
    Revoke {
        #[arg(long)]
        machine: Option<String>,
        #[arg(long)]
        point: Option<String>,
    },
    /// Record point -> source machine lineage for multi-generation revocation
    Lineage {
        #[arg(long)]
        point: String,
        #[arg(long)]
        source_machine: String,
    },
    /// Show recent audit log events
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let base = cli.admin.trim_end_matches('/');
    let client = reqwest::Client::new();

    match cli.cmd {
        Command::Status => {
            let resp = client.get(format!("{base}/admin/status")).send().await?;
            print_response(resp).await?;
        }
        Command::Promote { machine_id } => {
            let resp = client
                .post(format!("{base}/admin/promote"))
                .json(&serde_json::json!({ "machine_id": machine_id }))
                .send()
                .await?;
            print_response(resp).await?;
        }
        Command::Revoke { machine, point } => {
            if machine.is_none() && point.is_none() {
                bail!("provide --machine <id> or --point <id>");
            }
            let resp = client
                .post(format!("{base}/admin/revoke"))
                .json(&serde_json::json!({ "machine_id": machine, "point_id": point }))
                .send()
                .await?;
            print_response(resp).await?;
        }
        Command::Lineage {
            point,
            source_machine,
        } => {
            let resp = client
                .post(format!("{base}/admin/lineage"))
                .json(
                    &serde_json::json!({ "point_id": point, "source_machine_id": source_machine }),
                )
                .send()
                .await?;
            print_response(resp).await?;
        }
        Command::Audit { limit } => {
            let resp = client
                .get(format!("{base}/admin/audit?limit={limit}"))
                .send()
                .await?;
            print_response(resp).await?;
        }
    }

    Ok(())
}

async fn print_response(resp: reqwest::Response) -> Result<()> {
    let status = resp.status();
    let text = resp.text().await.context("reading admin response")?;
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        println!("{text}");
    }
    if !status.is_success() {
        bail!("admin API returned HTTP {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_all_subcommands() {
        let c1 = Cli::parse_from(["cordon-ctl", "status"]);
        assert!(matches!(c1.cmd, Command::Status));

        let c2 = Cli::parse_from(["cordon-ctl", "promote", "mch_child"]);
        assert!(matches!(c2.cmd, Command::Promote { machine_id } if machine_id == "mch_child"));

        let c3 = Cli::parse_from(["cordon-ctl", "revoke", "--point", "pnt_1"]);
        assert!(matches!(c3.cmd, Command::Revoke { point: Some(p), .. } if p == "pnt_1"));

        let c4 = Cli::parse_from(["cordon-ctl", "audit", "--limit", "25"]);
        assert!(matches!(c4.cmd, Command::Audit { limit: 25 }));
    }
}
