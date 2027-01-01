/// Default compile-time resource limit constants enforced fail-closed across MTC1.
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_JSON_NODES: usize = 65_536;
pub const MAX_JSON_STRING_BYTES: usize = 65_536;
pub const MAX_TASKS: usize = 4_096;
pub const MAX_EDGES: usize = 32_768;
pub const MAX_INPUTS_PER_TASK: usize = 1_024;
pub const MAX_OUTPUTS_PER_TASK: usize = 256;
pub const MAX_TOTAL_IO_FILES: usize = 16_384;
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_ACTION_OUTPUT_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_REPLACE_EXPANSION: usize = 16 * 1024 * 1024;
pub const MAX_SORT_LINES: usize = 65_536;
pub const MAX_ARGV_COUNT: usize = 128;
pub const MAX_ARGV_BYTES: usize = 65_536;
pub const MAX_ENV_COUNT: usize = 128;
pub const MAX_ENV_BYTES: usize = 65_536;
pub const MAX_PATH_BYTES: usize = 1_024;
pub const MAX_PATH_DEPTH: usize = 32;
pub const MAX_COMPONENT_BYTES: usize = 255;
pub const MAX_TREE_ENTRIES: usize = 4_096;
pub const MAX_TREE_BYTES: usize = 1_572_864;
/// 2 MiB covers worst-case legal built-in action preimages (1,067,548 B)
/// and is enforced identically on write (`ERR_RESOURCE_LIMIT`) and read (`ERR_CAS_CORRUPT`).
pub const MAX_ACTION_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_RECEIPT_BYTES: usize = 4_096;
pub const MAX_CAS_OBJECTS: usize = 65_536;
pub const MAX_CAS_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_WORKSPACE_SCAN_FILES: usize = 4_096;
pub const MAX_WORKSPACE_SCAN_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_AUDIT_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_VERSION_FILE_BYTES: usize = 64;
pub const MAX_PINS: usize = 1_024;
pub const MAX_PIN_ACTIONS: usize = 8_192;
pub const MAX_PIN_BYTES: usize = 1_048_576;
pub const MAX_GC_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_LOCK_FILE_BYTES: usize = 1_024;
pub const MAX_PARALLEL_JOBS: usize = 64;
pub const MAX_TRACE_BYTES: usize = 16 * 1024 * 1024;
/// 576 MiB covers a full-capacity 512 MiB CAS plus 64 MiB of MTCP1 framing and pin headroom.
pub const MAX_PACK_BYTES: u64 = 576 * 1024 * 1024;
pub const MAX_SVG_TASKS: usize = 512;
pub const MAX_SVG_BYTES: usize = 4 * 1024 * 1024;

/// Runtime-configurable resource caps defaulting to the hard compile-time limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceLimits {
    pub max_manifest_bytes: usize,
    pub max_json_depth: usize,
    pub max_json_nodes: usize,
    pub max_json_string_bytes: usize,
    pub max_tasks: usize,
    pub max_edges: usize,
    pub max_inputs_per_task: usize,
    pub max_outputs_per_task: usize,
    pub max_total_io_files: usize,
    pub max_file_bytes: u64,
    pub max_action_output_bytes: u64,
    pub max_replace_expansion: usize,
    pub max_sort_lines: usize,
    pub max_argv_count: usize,
    pub max_argv_bytes: usize,
    pub max_env_count: usize,
    pub max_env_bytes: usize,
    pub max_path_bytes: usize,
    pub max_path_depth: usize,
    pub max_component_bytes: usize,
    pub max_tree_entries: usize,
    pub max_tree_bytes: usize,
    pub max_action_bytes: usize,
    pub max_receipt_bytes: usize,
    pub max_cas_objects: usize,
    pub max_cas_total_bytes: u64,
    pub max_workspace_scan_files: usize,
    pub max_workspace_scan_bytes: u64,
    pub max_audit_total_bytes: u64,
    pub max_pins: usize,
    pub max_pin_actions: usize,
    pub max_pin_bytes: usize,
    pub max_gc_journal_bytes: usize,
    pub max_lock_file_bytes: usize,
    pub max_parallel_jobs: usize,
    pub max_trace_bytes: usize,
    pub max_pack_bytes: u64,
    pub max_svg_tasks: usize,
    pub max_svg_bytes: usize,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_manifest_bytes: MAX_MANIFEST_BYTES,
            max_json_depth: MAX_JSON_DEPTH,
            max_json_nodes: MAX_JSON_NODES,
            max_json_string_bytes: MAX_JSON_STRING_BYTES,
            max_tasks: MAX_TASKS,
            max_edges: MAX_EDGES,
            max_inputs_per_task: MAX_INPUTS_PER_TASK,
            max_outputs_per_task: MAX_OUTPUTS_PER_TASK,
            max_total_io_files: MAX_TOTAL_IO_FILES,
            max_file_bytes: MAX_FILE_BYTES,
            max_action_output_bytes: MAX_ACTION_OUTPUT_BYTES,
            max_replace_expansion: MAX_REPLACE_EXPANSION,
            max_sort_lines: MAX_SORT_LINES,
            max_argv_count: MAX_ARGV_COUNT,
            max_argv_bytes: MAX_ARGV_BYTES,
            max_env_count: MAX_ENV_COUNT,
            max_env_bytes: MAX_ENV_BYTES,
            max_path_bytes: MAX_PATH_BYTES,
            max_path_depth: MAX_PATH_DEPTH,
            max_component_bytes: MAX_COMPONENT_BYTES,
            max_tree_entries: MAX_TREE_ENTRIES,
            max_tree_bytes: MAX_TREE_BYTES,
            max_action_bytes: MAX_ACTION_BYTES,
            max_receipt_bytes: MAX_RECEIPT_BYTES,
            max_cas_objects: MAX_CAS_OBJECTS,
            max_cas_total_bytes: MAX_CAS_TOTAL_BYTES,
            max_workspace_scan_files: MAX_WORKSPACE_SCAN_FILES,
            max_workspace_scan_bytes: MAX_WORKSPACE_SCAN_BYTES,
            max_audit_total_bytes: MAX_AUDIT_TOTAL_BYTES,
            max_pins: MAX_PINS,
            max_pin_actions: MAX_PIN_ACTIONS,
            max_pin_bytes: MAX_PIN_BYTES,
            max_gc_journal_bytes: MAX_GC_JOURNAL_BYTES,
            max_lock_file_bytes: MAX_LOCK_FILE_BYTES,
            max_parallel_jobs: MAX_PARALLEL_JOBS,
            max_trace_bytes: MAX_TRACE_BYTES,
            max_pack_bytes: MAX_PACK_BYTES,
            max_svg_tasks: MAX_SVG_TASKS,
            max_svg_bytes: MAX_SVG_BYTES,
        }
    }
}
