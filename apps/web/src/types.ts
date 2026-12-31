export type VerdictKind =
  | "known_malicious"
  | "suspicious"
  | "no_threats_found"
  | "not_fully_checked";

export type SeverityKind = "info" | "low" | "medium" | "high" | "malicious";

export interface FindingItem {
  id: string;
  severity: SeverityKind;
  category: string;
  title: string;
  detail: string;
  path: string;
}

export interface BinaryInspection {
  format: string;
  architecture: string;
  has_embedded_signature: boolean;
  suspicious_imports: string[];
  packed_hint: string | null;
}

export interface AndroidPackageReport {
  package_name: string | null;
  permissions: string[];
  high_risk_permissions: string[];
  exported_components: string[];
  trackers_detected: string[];
  native_libraries: string[];
  dynamic_code_loading: string[];
  signer_sha256s: string[];
  signer_changed_from_baseline: boolean;
}

export type ScanDepth = "quick" | "medium" | "deep" | "custom";

export interface ToolCheckResult {
  id: string;
  label: string;
  description: string;
  status: string;
  summary: string;
}

export interface ScanToolConfig {
  depth: ScanDepth;
  use_yara: boolean;
  use_binary_audit: boolean;
  use_archive_unpack: boolean;
  use_secret_audit: boolean;
  use_authenticode: boolean;
  use_defender_cli: boolean;
  use_clamav_cli: boolean;
  use_circl_hashlookup: boolean;
  use_osv_dev: boolean;
  use_virustotal: boolean;
}

export interface ExternalToolAvailability {
  id: string;
  label: string;
  description: string;
  category: string;
  available: boolean;
  requires_network: boolean;
  availability_note: string;
}

export interface ScanReport {
  target_name: string;
  verdict: VerdictKind;
  reasons: string[];
  detected_type: string;
  sha256: string;
  blake3: string;
  size_bytes: number;
  entropy: number;
  findings: FindingItem[];
  binary_info: BinaryInspection | null;
  android_info: AndroidPackageReport | null;
  truncated_reason: string | null;
  engine_profile: string;
  origin_hint: string | null;
  build_files_detected: string[];
  tool_checks?: ToolCheckResult[];
}

export interface VirtualFileInput {
  path: string;
  data: number[];
}

export interface PlatformCapability {
  feature: string;
  level: "full" | "partial" | "impossible";
  reason: string;
}

export interface StartupEntry {
  name: string;
  source: string;
  command: string;
  runs_elevated: boolean;
}

export interface AdminHolderEntry {
  id: string;
  name: string;
  kind: string;
  executable_path: string | null;
  pid: number | null;
  scope: string;
  detail: string;
  is_critical: boolean;
  can_revoke: boolean;
  can_temp_grant: boolean;
  expires_at_unix: number | null;
  active_override: string | null;
}

export interface AdminSnapshot {
  is_app_elevated: boolean;
  session_unlocked?: boolean;
  holders: AdminHolderEntry[];
  startup: StartupEntry[];
  remediation_note: string;
}

export interface BatchAdminRevokeItem {
  kind: string;
  scope: string;
  target: string;
  pid: number | null;
}

export interface SandboxPolicy {
  preset: "strict_offline" | "build_repo" | "browser_document";
  allow_network: boolean;
  allow_camera_mic: boolean;
  allow_clipboard: boolean;
  allow_child_processes: boolean;
  allow_devices?: boolean;
  allow_admin: boolean;
  memory_limit_mb: number;
  time_limit_secs: number | null;
  shared_folder: string | null;
}

export interface SandboxInfo {
  strength: "strong_kernel_isolation" | "app_container_restricted" | "seatbelt_deprecated";
  presets: SandboxPolicy[];
}

export interface SystemFirewallRule {
  id: string;
  rule_name: string;
  display_name: string;
  direction: string;
  action: string;
  enabled: boolean;
  program: string | null;
  profile: string;
  source: string;
  expires_at_unix: number | null;
  temporary_kind: string | null;
}

export interface QuarantineRecord {
  id: string;
  original_path: string;
  vault_path: string;
  sha256: string;
  quarantined_at_unix: number;
  reason: string;
}

export interface ExtrasSnapshot {
  downloads_dir: string | null;
  downloads_file_count: number;
  quarantine: QuarantineRecord[];
}

export interface VirusTotalReview {
  sha256: string;
  report_url: string;
  upload_url: string;
  status: string;
  malicious_count: number;
  suspicious_count: number;
  undetected_count: number;
  harmless_count: number;
  flagged_vendors: string[];
  meaningful_name: string | null;
  summary: string;
  instructions: string;
}

export type AppDiscoveryTier = "user_apps" | "desktop_apps" | "system_all";

export interface InstalledAppCandidate {
  name: string;
  executable_path: string;
  source: string;
  resolved_via: string | null;
  tier?: AppDiscoveryTier;
}

export interface SandboxAppRule {
  id: string;
  group_name?: string;
  app_name: string;
  executable_path: string;
  preset: string;
  allow_network: boolean;
  allow_camera_mic: boolean;
  allow_clipboard: boolean;
  allow_child_processes: boolean;
  allow_devices?: boolean;
  memory_limit_mb: number;
  time_limit_secs: number | null;
  shared_folder: string | null;
  wrapper_path: string | null;
  desktop_shortcut_path: string | null;
  ifeo_intercept_enabled: boolean;
  enabled: boolean;
}

export interface SaveSandboxAppInput {
  id: string;
  group_name?: string;
  app_name: string;
  executable_path: string;
  preset: string;
  allow_network: boolean;
  allow_camera_mic: boolean;
  allow_clipboard: boolean;
  allow_child_processes: boolean;
  allow_devices: boolean;
  memory_limit_mb: number;
  time_limit_secs: number | null;
  shared_folder: string | null;
  create_desktop_shortcut: boolean;
  try_ifeo_intercept: boolean;
}

export interface SandboxTargetEntry {
  app_name: string;
  executable_path: string;
}

export interface SaveSandboxGroupInput {
  group_name: string;
  targets: SandboxTargetEntry[];
  preset: string;
  allow_network: boolean;
  allow_camera_mic: boolean;
  allow_clipboard: boolean;
  allow_child_processes: boolean;
  allow_devices: boolean;
  memory_limit_mb: number;
  time_limit_secs: number | null;
  shared_folder: string | null;
  create_desktop_shortcut: boolean;
  try_ifeo_intercept: boolean;
}

export interface SavedSandboxAppResult {
  rule: SandboxAppRule;
  status_note: string;
}
