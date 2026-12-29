use std::collections::{BTreeMap, BTreeSet};

use crate::dag;
use crate::error::{ErrorCode, MtcError};
use crate::json::{self, JsonValue};
use crate::limits::ResourceLimits;
use crate::path::RelPath;

pub const DEFAULT_CAS_REL: &str = ".mtc-cas";

/// Validated specification of one task inside an `mtc.manifest.v1` DAG.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskSpec {
    pub id: String,
    pub deps: Vec<String>,
    pub inputs: Vec<RelPath>,
    pub outputs: Vec<RelPath>,
    pub env: BTreeMap<String, String>,
    pub argv: Vec<String>,
}

/// Validated `mtc.manifest.v1` task graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub schema: String,
    pub tasks: Vec<TaskSpec>,
}

/// Concat input operand preserving exact `argv` order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConcatInput {
    Required(RelPath),
    IfExists(RelPath),
}

/// Replacement value source for `builtin:replace`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplaceTarget {
    Literal(String),
    EnvKey(String),
}

/// Mode for `builtin:count-bytes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CountBytesMode {
    Full,
    BytesOnly,
}

/// Mode for `builtin:audit-nondet`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditNondetMode {
    RunNonce,
    SandboxPath,
}

/// Statically validated S1 built-in operator call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedBuiltin {
    Copy {
        input: RelPath,
        output: RelPath,
        exec: bool,
    },
    Concat {
        sep: String,
        inputs: Vec<ConcatInput>,
        output: RelPath,
    },
    Replace {
        input: RelPath,
        output: RelPath,
        from: String,
        target: ReplaceTarget,
    },
    SortLines {
        unique: bool,
        input: RelPath,
        output: RelPath,
    },
    HashManifest {
        inputs: Vec<RelPath>,
        output: RelPath,
    },
    CountBytes {
        mode: CountBytesMode,
        input: RelPath,
        output: RelPath,
    },
    AuditNondet {
        mode: AuditNondetMode,
        input: RelPath,
        output: RelPath,
    },
}

/// Raw shape-parsed builtin arguments (before Rule 4 `RelPath` validation — F6).
#[derive(Clone, Debug)]
struct RawBuiltinShape {
    op: &'static str,
    items: Vec<(&'static str, Option<String>)>,
    out_raw: String,
}

impl RawBuiltinShape {
    fn path_operands(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for (flag, val) in &self.items {
            if matches!(*flag, "--in" | "--in-if-exists" | "--out") {
                if let Some(s) = val.as_deref() {
                    out.push(s);
                }
            }
        }
        out
    }
}

/// Parses and validates an `mtc.manifest.v1` JSON document using default `--cas` exclusion
/// (`.mtc-cas`).
pub fn parse_manifest(bytes: &[u8], limits: &ResourceLimits) -> Result<Manifest, MtcError> {
    parse_manifest_with_cas(bytes, Some(DEFAULT_CAS_REL), limits)
}

/// Parses and validates an `mtc.manifest.v1` JSON document enforcing exact Rules 1..10 precedence
/// plus F2 (`.hg`), F3 (directory prefix case-folding), F6 (Rule 2 shape-only / Rule 4 paths),
/// and F7 (`--out` statically bound to `task.outputs`).
pub fn parse_manifest_with_cas(
    bytes: &[u8],
    cas_rel: Option<&str>,
    limits: &ResourceLimits,
) -> Result<Manifest, MtcError> {
    if bytes.len() > limits.max_manifest_bytes {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "manifest size {} exceeds MAX_MANIFEST_BYTES ({})",
                bytes.len(),
                limits.max_manifest_bytes
            ),
        ));
    }

    let root = json::parse(bytes, limits)?;
    let root_obj = root.as_object().ok_or_else(|| {
        MtcError::new(ErrorCode::JsonSchema, "manifest root must be a JSON object")
    })?;

    // Rule 1: top-level known fields and schema check.
    for key in root_obj.keys() {
        if key != "schema" && key != "tasks" {
            return Err(MtcError::new(
                ErrorCode::UnknownField,
                format!("unknown top-level manifest field {key:?}"),
            ));
        }
    }

    let schema = root_obj
        .get("schema")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            MtcError::new(
                ErrorCode::JsonSchema,
                "manifest missing required string field \"schema\"",
            )
        })?;
    if schema != "mtc.manifest.v1" {
        return Err(MtcError::new(
            ErrorCode::UnsupportedSchema,
            format!("unsupported manifest schema {schema:?}"),
        ));
    }

    let raw_tasks = root_obj
        .get("tasks")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            MtcError::new(
                ErrorCode::JsonSchema,
                "manifest missing required array field \"tasks\"",
            )
        })?;

    if raw_tasks.len() > limits.max_tasks {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "task count {} exceeds MAX_TASKS ({})",
                raw_tasks.len(),
                limits.max_tasks
            ),
        ));
    }

    struct RawTask {
        id: String,
        deps: Vec<String>,
        inputs: Vec<String>,
        outputs: Vec<String>,
        env: BTreeMap<String, String>,
        argv: Vec<String>,
    }

    // Rule 1 (per-task): known fields, types, non-empty outputs and argv, early cap guards.
    let mut parsed_raw = Vec::with_capacity(raw_tasks.len());
    let mut total_edges: usize = 0;

    for (idx, item) in raw_tasks.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            MtcError::new(
                ErrorCode::JsonSchema,
                format!("tasks[{idx}] must be a JSON object"),
            )
        })?;
        for key in obj.keys() {
            if !matches!(
                key.as_str(),
                "id" | "deps" | "inputs" | "outputs" | "env" | "argv"
            ) {
                return Err(MtcError::new(
                    ErrorCode::UnknownField,
                    format!("unknown field {key:?} in tasks[{idx}]"),
                ));
            }
        }

        let id = obj
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                MtcError::new(
                    ErrorCode::JsonSchema,
                    format!("tasks[{idx}] missing string field \"id\""),
                )
            })?
            .to_owned();
        let deps = parse_string_array(obj.get("deps"), "deps", idx)?;
        let inputs = parse_string_array(obj.get("inputs"), "inputs", idx)?;
        let outputs = parse_string_array(obj.get("outputs"), "outputs", idx)?;
        let env = parse_env_object(obj.get("env"), idx)?;
        let argv = parse_string_array(obj.get("argv"), "argv", idx)?;

        if outputs.is_empty() {
            return Err(MtcError::new(
                ErrorCode::EmptyOutputs,
                format!("task {id:?} has empty outputs array"),
            ));
        }
        if argv.is_empty() {
            return Err(MtcError::new(
                ErrorCode::EmptyArgv,
                format!("task {id:?} has empty argv array"),
            ));
        }

        total_edges = total_edges.saturating_add(deps.len());
        if total_edges > limits.max_edges {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!("total DAG edges exceed MAX_EDGES ({})", limits.max_edges),
            ));
        }
        if inputs.len() > limits.max_inputs_per_task {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "task {id:?} input count {} exceeds MAX_INPUTS_PER_TASK ({})",
                    inputs.len(),
                    limits.max_inputs_per_task
                ),
            ));
        }
        if outputs.len() > limits.max_outputs_per_task {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "task {id:?} output count {} exceeds MAX_OUTPUTS_PER_TASK ({})",
                    outputs.len(),
                    limits.max_outputs_per_task
                ),
            ));
        }
        if argv.len() > limits.max_argv_count {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "task {id:?} argv count {} exceeds MAX_ARGV_COUNT ({})",
                    argv.len(),
                    limits.max_argv_count
                ),
            ));
        }
        let argv_bytes: usize = argv.iter().map(String::len).sum();
        if argv_bytes > limits.max_argv_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "task {id:?} argv bytes {argv_bytes} exceeds MAX_ARGV_BYTES ({})",
                    limits.max_argv_bytes
                ),
            ));
        }
        if env.len() > limits.max_env_count {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "task {id:?} env count {} exceeds MAX_ENV_COUNT ({})",
                    env.len(),
                    limits.max_env_count
                ),
            ));
        }
        let env_bytes: usize = env.iter().map(|(k, v)| k.len() + v.len()).sum();
        if env_bytes > limits.max_env_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "task {id:?} env bytes {env_bytes} exceeds MAX_ENV_BYTES ({})",
                    limits.max_env_bytes
                ),
            ));
        }

        parsed_raw.push(RawTask {
            id,
            deps,
            inputs,
            outputs,
            env,
            argv,
        });
    }

    // Rule 2: Task IDs, env keys, and static builtin argv SHAPE ONLY (F6).
    let mut task_ids: BTreeSet<&str> = BTreeSet::new();
    let mut shapes: Vec<RawBuiltinShape> = Vec::with_capacity(parsed_raw.len());
    for task in &parsed_raw {
        if !is_valid_task_id(&task.id) {
            return Err(MtcError::new(
                ErrorCode::InvalidTaskId,
                format!("invalid task id {:?}", task.id),
            ));
        }
        if !task_ids.insert(task.id.as_str()) {
            return Err(MtcError::new(
                ErrorCode::DuplicateTaskId,
                format!("duplicate task id {:?}", task.id),
            ));
        }
        for key in task.env.keys() {
            if !is_valid_env_key(key) {
                return Err(MtcError::new(
                    ErrorCode::InvalidEnvKey,
                    format!("invalid env key {key:?} in task {:?}", task.id),
                ));
            }
        }
        shapes.push(parse_builtin_shape(&task.argv)?);
    }

    // Rule 3: Dependency references (existence & uniqueness within task.deps).
    for task in &parsed_raw {
        let mut seen_deps: BTreeSet<&str> = BTreeSet::new();
        for dep in &task.deps {
            if !task_ids.contains(dep.as_str()) {
                return Err(MtcError::new(
                    ErrorCode::UnknownDep,
                    format!("task {:?} references unknown dependency {dep:?}", task.id),
                ));
            }
            if !seen_deps.insert(dep.as_str()) {
                return Err(MtcError::new(
                    ErrorCode::DuplicateDep,
                    format!("task {:?} has duplicate dependency {dep:?}", task.id),
                ));
            }
        }
    }

    // Rule 4 (manifest-wide staged sub-passes in deterministic task -> inputs -> outputs -> argv order, F2 & F6):
    // 4a: Lexical RelPath validity.
    let mut rel_inputs: Vec<Vec<RelPath>> = Vec::with_capacity(parsed_raw.len());
    let mut rel_outputs: Vec<Vec<RelPath>> = Vec::with_capacity(parsed_raw.len());
    let mut rel_argv_paths: Vec<Vec<RelPath>> = Vec::with_capacity(parsed_raw.len());

    for (task, shape) in parsed_raw.iter().zip(shapes.iter()) {
        let mut ins = Vec::with_capacity(task.inputs.len());
        for p in &task.inputs {
            ins.push(RelPath::parse_lexical_with_limits(p, limits)?);
        }
        let mut outs = Vec::with_capacity(task.outputs.len());
        for p in &task.outputs {
            outs.push(RelPath::parse_lexical_with_limits(p, limits)?);
        }
        let mut a_paths = Vec::new();
        for p in shape.path_operands() {
            a_paths.push(RelPath::parse_lexical_with_limits(p, limits)?);
        }
        rel_inputs.push(ins);
        rel_outputs.push(outs);
        rel_argv_paths.push(a_paths);
    }

    // 4b: Reserved VCS directory components (.git and .hg, ASCII case-insensitive — F2).
    for idx in 0..parsed_raw.len() {
        for p in rel_inputs[idx]
            .iter()
            .chain(rel_outputs[idx].iter())
            .chain(rel_argv_paths[idx].iter())
        {
            if p.has_reserved_component() {
                return Err(MtcError::new(
                    ErrorCode::ReservedPath,
                    format!(
                        "path {:?} contains reserved VCS directory component",
                        p.as_str()
                    ),
                ));
            }
        }
    }

    // 4c: --cas exclusion (ASCII case-insensitive).
    if let Some(cr) = cas_rel {
        for idx in 0..parsed_raw.len() {
            for p in rel_inputs[idx]
                .iter()
                .chain(rel_outputs[idx].iter())
                .chain(rel_argv_paths[idx].iter())
            {
                if p.is_in_cas(cr) {
                    return Err(MtcError::new(
                        ErrorCode::PathInCas,
                        format!("path {:?} lies inside CAS directory {cr:?}", p.as_str()),
                    ));
                }
            }
        }
    }

    // Rule 5: Within-list uniqueness (ASCII case-insensitive).
    for idx in 0..parsed_raw.len() {
        let mut seen_in = BTreeSet::new();
        for p in &rel_inputs[idx] {
            if !seen_in.insert(p.folded()) {
                return Err(MtcError::new(
                    ErrorCode::DuplicatePath,
                    format!(
                        "duplicate input path {:?} in task {:?}",
                        p.as_str(),
                        parsed_raw[idx].id
                    ),
                ));
            }
        }
        let mut seen_out = BTreeSet::new();
        for p in &rel_outputs[idx] {
            if !seen_out.insert(p.folded()) {
                return Err(MtcError::new(
                    ErrorCode::DuplicatePath,
                    format!(
                        "duplicate output path {:?} in task {:?}",
                        p.as_str(),
                        parsed_raw[idx].id
                    ),
                ));
            }
        }
    }

    // Rule 6: Cross-task output disjointness (precedes Rule 8 ERR_PATH_CONFLICT).
    let mut output_owner: BTreeMap<String, &str> = BTreeMap::new();
    for (idx, task) in parsed_raw.iter().enumerate() {
        for p in &rel_outputs[idx] {
            let folded = p.folded();
            if let Some(&prev) = output_owner.get(&folded) {
                if prev != task.id.as_str() {
                    return Err(MtcError::new(
                        ErrorCode::OverlappingOutput,
                        format!(
                            "output {:?} overlaps between tasks {:?} and {:?}",
                            p.as_str(),
                            prev,
                            task.id
                        ),
                    ));
                }
            }
            output_owner.insert(folded, task.id.as_str());
        }
    }
    for (folded, &tid) in &output_owner {
        for (slash_idx, b) in folded.bytes().enumerate() {
            if b == b'/' {
                let prefix = &folded[..slash_idx];
                if let Some(&other) = output_owner.get(prefix) {
                    if other != tid {
                        return Err(MtcError::new(
                            ErrorCode::OverlappingOutput,
                            format!(
                                "output prefix {:?} of task {:?} overlaps output {:?} of task {:?}",
                                prefix, other, folded, tid
                            ),
                        ));
                    }
                }
            }
        }
    }

    // Rule 7: Same-task I/O overlap, then generated-path-in-inputs (both case-insensitive).
    for (idx, task) in parsed_raw.iter().enumerate() {
        let task_outs: BTreeSet<String> = rel_outputs[idx].iter().map(RelPath::folded).collect();
        for p in &rel_inputs[idx] {
            if task_outs.contains(&p.folded()) {
                return Err(MtcError::new(
                    ErrorCode::SelfIoOverlap,
                    format!(
                        "task {:?} declares {:?} as both input and output",
                        task.id,
                        p.as_str()
                    ),
                ));
            }
        }
    }
    for (idx, task) in parsed_raw.iter().enumerate() {
        for p in &rel_inputs[idx] {
            if let Some(&owner_id) = output_owner.get(&p.folded()) {
                if owner_id != task.id.as_str() {
                    return Err(MtcError::new(
                        ErrorCode::GeneratedPathInInputs,
                        format!(
                            "task {:?} lists generated output {:?} of task {:?} in inputs; consume via deps",
                            task.id,
                            p.as_str(),
                            owner_id
                        ),
                    ));
                }
            }
        }
    }

    // Rule 8: Remaining file/dir prefix collisions, cross-case path collisions,
    // AND F3 directory-prefix ASCII case-folding collisions!
    let mut exact_paths: BTreeMap<String, &str> = BTreeMap::new();
    let mut dir_spellings: BTreeMap<String, &str> = BTreeMap::new();
    let mut unique_io: BTreeSet<&str> = BTreeSet::new();

    for idx in 0..parsed_raw.len() {
        for p in rel_inputs[idx].iter().chain(rel_outputs[idx].iter()) {
            unique_io.insert(p.as_str());
            let folded = p.folded();
            if let Some(&existing) = exact_paths.get(&folded) {
                if existing != p.as_str() {
                    return Err(MtcError::new(
                        ErrorCode::PathConflict,
                        format!(
                            "ASCII case-fold path conflict between {:?} and {:?}",
                            existing,
                            p.as_str()
                        ),
                    ));
                }
            }
            exact_paths.insert(folded, p.as_str());

            for dir_pref in p.parent_prefixes() {
                let dir_folded = dir_pref.to_ascii_lowercase();
                if let Some(&existing_dir) = dir_spellings.get(&dir_folded) {
                    if existing_dir != dir_pref {
                        return Err(MtcError::new(
                            ErrorCode::PathConflict,
                            format!(
                                "directory prefix ASCII case-fold conflict between {:?} and {:?}",
                                existing_dir, dir_pref
                            ),
                        ));
                    }
                }
                dir_spellings.insert(dir_folded, dir_pref);
            }
        }
    }
    for (folded, &raw_path) in &exact_paths {
        for (slash_idx, b) in folded.bytes().enumerate() {
            if b == b'/' {
                let prefix = &folded[..slash_idx];
                if let Some(&conflict_file) = exact_paths.get(prefix) {
                    return Err(MtcError::new(
                        ErrorCode::PathConflict,
                        format!(
                            "file/directory prefix conflict between {:?} and {:?}",
                            conflict_file, raw_path
                        ),
                    ));
                }
            }
        }
    }

    // F7: Statically require every `--out` operand to be one of the task's declared outputs.
    for (idx, (task, shape)) in parsed_raw.iter().zip(shapes.iter()).enumerate() {
        if !rel_outputs[idx]
            .iter()
            .any(|o| o.as_str() == shape.out_raw.as_str())
        {
            return Err(MtcError::new(
                ErrorCode::InvalidArgv,
                format!(
                    "task {:?} --out operand {:?} is not in task.outputs",
                    task.id, shape.out_raw
                ),
            ));
        }
    }

    // Rule 10 (unique IO file count cap).
    if unique_io.len() > limits.max_total_io_files {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "unique manifest I/O path count {} exceeds MAX_TOTAL_IO_FILES ({})",
                unique_io.len(),
                limits.max_total_io_files
            ),
        ));
    }

    let mut tasks = Vec::with_capacity(parsed_raw.len());
    for ((raw, ins), outs) in parsed_raw.into_iter().zip(rel_inputs).zip(rel_outputs) {
        tasks.push(TaskSpec {
            id: raw.id,
            deps: raw.deps,
            inputs: ins,
            outputs: outs,
            env: raw.env,
            argv: raw.argv,
        });
    }

    let manifest = Manifest {
        schema: "mtc.manifest.v1".to_owned(),
        tasks,
    };

    // Rule 9: DAG acyclicity via deterministic Kahn topological sort.
    let _ = dag::topo_sort_lex(&manifest)?;

    Ok(manifest)
}

/// Validates that no path in a `Manifest` (inputs, outputs, or argv path operands) falls inside
/// `cas_rel` under ASCII case-folding.
pub fn validate_manifest_cas_exclusion(manifest: &Manifest, cas_rel: &str) -> Result<(), MtcError> {
    for task in &manifest.tasks {
        for p in task.inputs.iter().chain(task.outputs.iter()) {
            if p.is_in_cas(cas_rel) {
                return Err(MtcError::new(
                    ErrorCode::PathInCas,
                    format!(
                        "path {:?} in task {:?} lies inside CAS directory {cas_rel:?}",
                        p.as_str(),
                        task.id
                    ),
                ));
            }
        }
        let shape = parse_builtin_shape(&task.argv)?;
        for raw_p in shape.path_operands() {
            let rel = RelPath::parse_lexical(raw_p)?;
            if rel.is_in_cas(cas_rel) {
                return Err(MtcError::new(
                    ErrorCode::PathInCas,
                    format!(
                        "argv path {:?} in task {:?} lies inside CAS directory {cas_rel:?}",
                        raw_p, task.id
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Parses a task's `argv` into a strongly-typed `ParsedBuiltin` (including full `RelPath` and
/// `.git`/`.hg` validation).
pub fn parse_builtin_argv(argv: &[String]) -> Result<ParsedBuiltin, MtcError> {
    let shape = parse_builtin_shape(argv)?;
    let output = RelPath::parse(&shape.out_raw)?;

    match shape.op {
        "builtin:copy" => {
            let input = RelPath::parse(find_value(&shape.items, "--in")?)?;
            let exec = shape.items.iter().any(|(f, _)| *f == "--exec");
            Ok(ParsedBuiltin::Copy {
                input,
                output,
                exec,
            })
        }
        "builtin:concat" => {
            let sep = shape
                .items
                .iter()
                .find_map(|(f, v)| (*f == "--sep").then(|| v.clone().unwrap_or_default()))
                .unwrap_or_default();
            let mut inputs = Vec::new();
            for (flag, val) in &shape.items {
                if *flag == "--in" {
                    let s = val.as_deref().ok_or_else(|| {
                        MtcError::new(ErrorCode::InvalidArgv, "missing value for --in")
                    })?;
                    inputs.push(ConcatInput::Required(RelPath::parse(s)?));
                } else if *flag == "--in-if-exists" {
                    let s = val.as_deref().ok_or_else(|| {
                        MtcError::new(ErrorCode::InvalidArgv, "missing value for --in-if-exists")
                    })?;
                    inputs.push(ConcatInput::IfExists(RelPath::parse(s)?));
                }
            }
            Ok(ParsedBuiltin::Concat {
                sep,
                inputs,
                output,
            })
        }
        "builtin:replace" => {
            let input = RelPath::parse(find_value(&shape.items, "--in")?)?;
            let from = find_value(&shape.items, "--from")?.to_owned();
            let target = if let Ok(lit) = find_value(&shape.items, "--to") {
                ReplaceTarget::Literal(lit.to_owned())
            } else {
                ReplaceTarget::EnvKey(find_value(&shape.items, "--to-env")?.to_owned())
            };
            Ok(ParsedBuiltin::Replace {
                input,
                output,
                from,
                target,
            })
        }
        "builtin:sort-lines" => {
            let input = RelPath::parse(find_value(&shape.items, "--in")?)?;
            let unique = shape.items.iter().any(|(f, _)| *f == "--unique");
            Ok(ParsedBuiltin::SortLines {
                unique,
                input,
                output,
            })
        }
        "builtin:hash-manifest" => {
            let mut inputs = Vec::new();
            for (flag, val) in &shape.items {
                if *flag == "--in" {
                    let s = val.as_deref().ok_or_else(|| {
                        MtcError::new(ErrorCode::InvalidArgv, "missing value for --in")
                    })?;
                    inputs.push(RelPath::parse(s)?);
                }
            }
            Ok(ParsedBuiltin::HashManifest { inputs, output })
        }
        "builtin:count-bytes" => {
            let input = RelPath::parse(find_value(&shape.items, "--in")?)?;
            let mode = match find_value(&shape.items, "--mode").ok() {
                None | Some("full") => CountBytesMode::Full,
                Some("bytes-only") => CountBytesMode::BytesOnly,
                Some(other) => {
                    return Err(MtcError::new(
                        ErrorCode::InvalidArgv,
                        format!("invalid --mode {other:?} for builtin:count-bytes"),
                    ));
                }
            };
            Ok(ParsedBuiltin::CountBytes {
                mode,
                input,
                output,
            })
        }
        "builtin:audit-nondet" => {
            let input = RelPath::parse(find_value(&shape.items, "--in")?)?;
            let mode = match find_value(&shape.items, "--mode")? {
                "run-nonce" => AuditNondetMode::RunNonce,
                "sandbox-path" => AuditNondetMode::SandboxPath,
                other => {
                    return Err(MtcError::new(
                        ErrorCode::InvalidArgv,
                        format!("invalid --mode {other:?} for builtin:audit-nondet"),
                    ));
                }
            };
            Ok(ParsedBuiltin::AuditNondet {
                mode,
                input,
                output,
            })
        }
        other => Err(MtcError::new(
            ErrorCode::UnknownAction,
            format!("unknown action {other:?}"),
        )),
    }
}

fn find_value<'a>(
    items: &'a [(&'static str, Option<String>)],
    flag: &str,
) -> Result<&'a str, MtcError> {
    items
        .iter()
        .find_map(|(f, v)| (*f == flag).then_some(v.as_deref()).flatten())
        .ok_or_else(|| MtcError::new(ErrorCode::InvalidArgv, format!("missing required {flag}")))
}

/// Validates builtin operator registry membership and flag/operand shape ONLY (Rule 2 / F6).
fn parse_builtin_shape(argv: &[String]) -> Result<RawBuiltinShape, MtcError> {
    let Some(first) = argv.first() else {
        return Err(MtcError::new(ErrorCode::EmptyArgv, "argv cannot be empty"));
    };
    let op: &'static str = match first.as_str() {
        "builtin:copy" => "builtin:copy",
        "builtin:concat" => "builtin:concat",
        "builtin:replace" => "builtin:replace",
        "builtin:sort-lines" => "builtin:sort-lines",
        "builtin:hash-manifest" => "builtin:hash-manifest",
        "builtin:count-bytes" => "builtin:count-bytes",
        "builtin:audit-nondet" => "builtin:audit-nondet",
        other => {
            return Err(MtcError::new(
                ErrorCode::UnknownAction,
                format!("unknown action {other:?}; only frozen S1 builtin:* actions are allowed"),
            ));
        }
    };

    let mut items: Vec<(&'static str, Option<String>)> = Vec::new();
    let mut i = 1usize;
    while i < argv.len() {
        let tok = argv[i].as_str();
        let valued_flag: Option<&'static str> = match tok {
            "--in" => Some("--in"),
            "--in-if-exists" => Some("--in-if-exists"),
            "--out" => Some("--out"),
            "--sep" => Some("--sep"),
            "--mode" => Some("--mode"),
            "--from" => Some("--from"),
            "--to" => Some("--to"),
            "--to-env" => Some("--to-env"),
            _ => None,
        };
        if let Some(flag) = valued_flag {
            let Some(val) = argv.get(i + 1) else {
                return Err(MtcError::new(
                    ErrorCode::InvalidArgv,
                    format!("{op}: flag {flag} requires a value"),
                ));
            };
            items.push((flag, Some(val.clone())));
            i += 2;
        } else if tok == "--exec" {
            items.push(("--exec", None));
            i += 1;
        } else if tok == "--unique" {
            items.push(("--unique", None));
            i += 1;
        } else {
            return Err(MtcError::new(
                ErrorCode::InvalidArgv,
                format!("{op}: unexpected argument {tok:?}"),
            ));
        }
    }

    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for &(flag, _) in &items {
        if !flag_allowed_for(op, flag) {
            return Err(MtcError::new(
                ErrorCode::InvalidArgv,
                format!("{op}: unsupported flag {flag}"),
            ));
        }
        *counts.entry(flag).or_insert(0) += 1;
    }

    if counts.get("--out").copied().unwrap_or(0) != 1 {
        return Err(MtcError::new(
            ErrorCode::InvalidArgv,
            format!("{op}: requires exactly one --out flag"),
        ));
    }
    for (&flag, &cnt) in &counts {
        if cnt > 1 && !flag_repeatable_for(op, flag) {
            return Err(MtcError::new(
                ErrorCode::InvalidArgv,
                format!("{op}: duplicate non-repeatable flag {flag}"),
            ));
        }
    }

    let valid = match op {
        "builtin:copy" | "builtin:sort-lines" | "builtin:hash-manifest" => {
            counts.get("--in").copied().unwrap_or(0) >= 1
        }
        "builtin:concat" => {
            counts.get("--in").copied().unwrap_or(0)
                + counts.get("--in-if-exists").copied().unwrap_or(0)
                >= 1
        }
        "builtin:replace" => {
            let has_in = counts.get("--in").copied().unwrap_or(0) == 1;
            let non_empty_from = find_value(&items, "--from").is_ok_and(|s| !s.is_empty());
            let has_to = counts.get("--to").copied().unwrap_or(0) == 1;
            let has_to_env = counts.get("--to-env").copied().unwrap_or(0) == 1;
            let valid_to_env = if has_to_env {
                find_value(&items, "--to-env").is_ok_and(is_valid_env_key)
            } else {
                true
            };
            has_in && non_empty_from && (has_to ^ has_to_env) && valid_to_env
        }
        "builtin:count-bytes" => {
            let has_in = counts.get("--in").copied().unwrap_or(0) == 1;
            let mode_ok = match find_value(&items, "--mode").ok() {
                None | Some("full") | Some("bytes-only") => true,
                Some(_) => false,
            };
            has_in && mode_ok
        }
        "builtin:audit-nondet" => {
            let has_in = counts.get("--in").copied().unwrap_or(0) == 1;
            let mode_ok = matches!(
                find_value(&items, "--mode").ok(),
                Some("run-nonce" | "sandbox-path")
            );
            has_in && mode_ok
        }
        _ => false,
    };

    if !valid {
        return Err(MtcError::new(
            ErrorCode::InvalidArgv,
            format!("{op}: invalid or missing required arguments"),
        ));
    }

    let out_raw = find_value(&items, "--out")?.to_owned();
    Ok(RawBuiltinShape { op, items, out_raw })
}

fn flag_allowed_for(op: &str, flag: &str) -> bool {
    match op {
        "builtin:copy" => matches!(flag, "--in" | "--out" | "--exec"),
        "builtin:concat" => matches!(flag, "--sep" | "--in" | "--in-if-exists" | "--out"),
        "builtin:replace" => matches!(flag, "--in" | "--out" | "--from" | "--to" | "--to-env"),
        "builtin:sort-lines" => matches!(flag, "--unique" | "--in" | "--out"),
        "builtin:hash-manifest" => matches!(flag, "--in" | "--out"),
        "builtin:count-bytes" => matches!(flag, "--mode" | "--in" | "--out"),
        "builtin:audit-nondet" => matches!(flag, "--mode" | "--in" | "--out"),
        _ => false,
    }
}

fn flag_repeatable_for(op: &str, flag: &str) -> bool {
    match op {
        "builtin:concat" => matches!(flag, "--in" | "--in-if-exists"),
        "builtin:hash-manifest" => flag == "--in",
        _ => false,
    }
}

pub fn is_valid_task_id(id: &str) -> bool {
    let raw = id.as_bytes();
    if raw.is_empty() || raw.len() > 128 {
        return false;
    }
    raw.iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn is_valid_env_key(key: &str) -> bool {
    let raw = key.as_bytes();
    if raw.is_empty() || raw.len() > 128 {
        return false;
    }
    let first = raw[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    raw[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn parse_string_array(
    val: Option<&JsonValue>,
    field: &str,
    task_idx: usize,
) -> Result<Vec<String>, MtcError> {
    let arr = val.and_then(JsonValue::as_array).ok_or_else(|| {
        MtcError::new(
            ErrorCode::JsonSchema,
            format!("tasks[{task_idx}] missing array field {field:?}"),
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            MtcError::new(
                ErrorCode::JsonSchema,
                format!("tasks[{task_idx}].{field}[{i}] must be a string"),
            )
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parse_env_object(
    val: Option<&JsonValue>,
    task_idx: usize,
) -> Result<BTreeMap<String, String>, MtcError> {
    let obj = val.and_then(JsonValue::as_object).ok_or_else(|| {
        MtcError::new(
            ErrorCode::JsonSchema,
            format!("tasks[{task_idx}] missing object field \"env\""),
        )
    })?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = v.as_str().ok_or_else(|| {
            MtcError::new(
                ErrorCode::JsonSchema,
                format!("tasks[{task_idx}].env[{k:?}] must be a string"),
            )
        })?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}
