pub mod broker {
    pub mod crypto {
        use sha2::{Digest, Sha256};
        pub fn sha256_hex(data: &[u8]) -> String {
            let mut h = Sha256::new();
            h.update(data);
            h.finalize().iter().map(|b| format!("{b:02x}")).collect()
        }
    }
}

pub mod local_tools {
    use std::path::Path;
    use std::process::Command;
    pub fn run_workspace_command<F>(
        ws: &Path,
        prog: &str,
        make_args: F,
        _timeout_secs: u64,
    ) -> Result<(i32, String), String>
    where
        F: FnOnce(&Path) -> Result<Vec<String>, String>,
    {
        let scratch = std::env::temp_dir().join(format!("aions-office-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&scratch);
        let args = make_args(&scratch)?;
        let out = Command::new(prog)
            .args(&args)
            .current_dir(ws)
            .output()
            .map_err(|e| format!("ERR_EXEC({prog}): {e}"))?;
        let _ = std::fs::remove_dir_all(&scratch);
        let code = out.status.code().unwrap_or(-1);
        let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
        combined.push_str(&String::from_utf8_lossy(&out.stderr));
        Ok((code, combined))
    }
}

pub mod office_pro;
