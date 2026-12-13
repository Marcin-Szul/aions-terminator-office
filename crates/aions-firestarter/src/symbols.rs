// SPDX-License-Identifier: MIT

use crate::ir::{valid_id, IrAction};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

const MAX_BOOK_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RequiredParam {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub default: Option<Value>,
    #[serde(default)]
    pub extract_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CbmsRuleSymbol {
    pub symbol_id: String,
    pub es_roots: Vec<String>,
    pub domain: String,
    #[serde(default)]
    pub priority: u32,
    #[serde(default)]
    pub triggers: Vec<String>,
    #[serde(default)]
    pub exclusive_group: Option<String>,
    #[serde(default)]
    pub required_params: Vec<RequiredParam>,
    #[serde(default)]
    pub requires_symbols: Vec<String>,
    #[serde(default)]
    pub requires_facts: Vec<String>,
    #[serde(default)]
    pub provides_facts: Vec<String>,
    #[serde(default)]
    pub requires_threads_ready: Vec<String>,
    #[serde(default)]
    pub requires_seats_online: Vec<String>,
    #[serde(default)]
    pub target_thread: Option<String>,
    pub action_template: IrAction,
}

impl CbmsRuleSymbol {
    pub fn validate(&self) -> Result<(), String> {
        valid_id(&self.symbol_id)?;
        if self.es_roots.is_empty() {
            return Err(format!("ERR_FIRESTARTER_EMPTY_ES_ROOTS: '{}'", self.symbol_id));
        }
        for dep in &self.requires_symbols {
            valid_id(dep)?;
            if dep == &self.symbol_id {
                return Err(format!("ERR_FIRESTARTER_SELF_DEP: '{}'", self.symbol_id));
            }
        }
        for p in &self.required_params {
            valid_id(&p.name)?;
        }
        if let IrAction::RevolverFire { read_only, .. } = &self.action_template {
            if !read_only {
                return Err(format!(
                    "ERR_FIRESTARTER_WRITE_REVOLVER_FORBIDDEN: '{}'",
                    self.symbol_id
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct CbmsCodebook {
    entries: BTreeMap<String, String>,
}

impl CbmsCodebook {
    pub fn embedded() -> Self {
        let mut entries = BTreeMap::new();
        for (k, v) in [
            ("plano", "計"),
            ("kodo", "碼"),
            ("testo", "験"),
            ("stato", "態"),
            ("kontrakto", "約"),
            ("sekureco", "安"),
            ("floto", "艦"),
            ("decido", "決"),
            ("eraro", "誤"),
            ("fakturo", "票"),
            ("prilaboro", "工"),
            ("kontrolo", "査"),
            ("servo", "務"),
            ("datumaro", "料"),
            ("raporto", "報"),
            ("esploro", "探"),
        ] {
            entries.insert(k.to_string(), v.to_string());
        }
        Self { entries }
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("ERR_FIRESTARTER_BOOK_STAT: {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("ERR_FIRESTARTER_BOOK_SYMLINK: {}", path.display()));
        }
        if meta.len() > MAX_BOOK_BYTES {
            return Err(format!("ERR_FIRESTARTER_BOOK_TOO_LARGE: {}", meta.len()));
        }
        let mut f = fs::File::open(path)
            .map_err(|e| format!("ERR_FIRESTARTER_BOOK_OPEN: {}: {e}", path.display()))?;
        let mut buf = String::new();
        f.by_ref()
            .take(MAX_BOOK_BYTES + 1)
            .read_to_string(&mut buf)
            .map_err(|e| format!("ERR_FIRESTARTER_BOOK_READ: {e}"))?;
        if buf.len() as u64 > MAX_BOOK_BYTES {
            return Err("ERR_FIRESTARTER_BOOK_TOO_LARGE".to_string());
        }
        let mut book = Self::embedded();
        for line in buf.lines() {
            let line = line.trim();
            if line.is_empty() || line == "CODEBOOK_CBMS_ES" || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let k = k.trim();
                let v = v.trim();
                if !k.is_empty() && !v.is_empty() {
                    book.entries.insert(k.to_string(), v.to_string());
                }
            }
        }
        Ok(book)
    }

    pub fn lookup_root(&self, root: &str) -> Option<&str> {
        self.entries.get(root).map(|s| s.as_str())
    }

    pub fn encode_roots(&self, roots: &[String]) -> String {
        let mut out = String::new();
        for r in roots {
            if let Some(g) = self.entries.get(r) {
                out.push_str(g);
            } else {
                out.push('[');
                out.push_str(r);
                out.push(']');
            }
        }
        out
    }
}

pub const BUILTIN_RULES: &[(&str, &str)] = &[
    (
        "cbms_vat_contract_forge.rule.json",
        r#"{
  "symbol_id": "cbms_vat_contract_forge",
  "es_roots": ["fakturo", "kontrakto", "kodo"],
  "domain": "spitfire_codegen",
  "priority": 100,
  "triggers": ["vat", "invoice", "faktura", "wycena", "podatek"],
  "required_params": [
    { "name": "vat_bps", "kind": "int_bps", "default": 2000, "extract_hint": "bps_or_pct" }
  ],
  "provides_facts": ["artifact:staged"],
  "action_template": {
    "engine": "spitfire_matrix",
    "matrix_id": "uk_vat_invoice",
    "module_id": "uk_vat_invoice",
    "params": {}
  }
}"#,
    ),
    (
        "cbms_saas_quote_forge.rule.json",
        r#"{
  "symbol_id": "cbms_saas_quote_forge",
  "es_roots": ["fakturo", "plano", "kodo"],
  "domain": "spitfire_codegen",
  "priority": 90,
  "triggers": ["saas", "subscription", "subskrypcja", "quote", "cennik"],
  "provides_facts": ["artifact:staged"],
  "action_template": {
    "engine": "spitfire_matrix",
    "matrix_id": "saas_subscription_quote",
    "module_id": "saas_subscription_quote",
    "params": {}
  }
}"#,
    ),
    (
        "cbms_fsm_escrow_forge.rule.json",
        r#"{
  "symbol_id": "cbms_fsm_escrow_forge",
  "es_roots": ["stato", "kontrakto", "kodo"],
  "domain": "spitfire_codegen",
  "priority": 90,
  "triggers": ["escrow", "milestone", "fsm", "maszyna stanow", "zlecenie"],
  "provides_facts": ["artifact:staged"],
  "action_template": {
    "engine": "spitfire_matrix",
    "matrix_id": "freelance_escrow_milestone",
    "module_id": "freelance_escrow_milestone",
    "params": {}
  }
}"#,
    ),
    (
        "cbms_anvil_algorithm_forge.rule.json",
        r#"{
  "symbol_id": "cbms_anvil_algorithm_forge",
  "es_roots": ["kodo", "testo", "kontrolo"],
  "domain": "spitfire_anvil",
  "priority": 95,
  "triggers": ["anvil", "rust_anvil", "forge_contract", "contract_id", "algorytm"],
  "required_params": [
    { "name": "contract_id", "kind": "ident", "default": null, "extract_hint": "contract_id" }
  ],
  "provides_facts": ["artifact:staged"],
  "action_template": {
    "engine": "spitfire_anvil",
    "contract_id": "{contract_id}",
    "module_id": "{contract_id}_v1"
  }
}"#,
    ),
    (
        "cbms_spitfire_stage_verify.rule.json",
        r#"{
  "symbol_id": "cbms_spitfire_stage_verify",
  "es_roots": ["testo", "stato", "kontrolo"],
  "domain": "revolver_ops",
  "priority": 80,
  "triggers": ["spitfire", "stage", "zweryfikuj", "verify_stage"],
  "requires_facts": ["artifact:staged"],
  "provides_facts": ["stage:verified"],
  "action_template": {
    "engine": "revolver_fire",
    "chambers": ["STATUS", "TASKS"],
    "need": "verify staged spitfire artifact and queue state",
    "read_only": true
  }
}"#,
    ),
    (
        "cbms_foreman_qc_handoff.rule.json",
        r#"{
  "symbol_id": "cbms_foreman_qc_handoff",
  "es_roots": ["kontrolo", "decido", "raporto"],
  "domain": "crew_delegation",
  "priority": 70,
  "triggers": ["foreman", "qc", "przeglad", "review"],
  "requires_facts": ["stage:verified"],
  "requires_seats_online": ["foreman"],
  "action_template": {
    "engine": "delegate_seat",
    "target_role": "foreman",
    "reason": "Review staged artifact and promote if clean"
  }
}"#,
    ),
    (
        "cbms_inspector_audit_gate.rule.json",
        r#"{
  "symbol_id": "cbms_inspector_audit_gate",
  "es_roots": ["kontrolo", "sekureco", "testo"],
  "domain": "crew_delegation",
  "priority": 70,
  "triggers": ["verifier", "inspector", "audyt", "audit"],
  "requires_facts": ["stage:verified"],
  "requires_seats_online": ["inspector"],
  "action_template": {
    "engine": "delegate_seat",
    "target_role": "inspector",
    "reason": "Independent read-only audit of staged artifact"
  }
}"#,
    ),
    (
        "cbms_fleet_cbms_diagnostics.rule.json",
        r#"{
  "symbol_id": "cbms_fleet_cbms_diagnostics",
  "es_roots": ["floto", "stato", "raporto"],
  "domain": "revolver_ops",
  "priority": 60,
  "triggers": ["fleet", "flota", "cbms", "status", "diagnostyka", "tle"],
  "provides_facts": ["fleet:inspected"],
  "action_template": {
    "engine": "revolver_fire",
    "chambers": ["TIME", "STATUS", "LINUX"],
    "need": "inspect fleet, services, and CBMS state",
    "read_only": true
  }
}"#,
    ),
];
