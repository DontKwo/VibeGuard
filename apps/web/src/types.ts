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

export interface ProcessEntry {
  pid: number;
  ppid: number;
  name: string;
  exe_path: string | null;
  publisher: string | null;
  is_elevated: boolean;
  is_critical: boolean;
}

export interface ProcessGroup {
  group_id: string;
  label: string;
  match_basis: string;
  name_hint_only: boolean;
  pids: number[];
}

export interface StartupEntry {
  name: string;
  source: string;
  command: string;
  runs_elevated: boolean;
}

export interface AdminSnapshot {
  elevated: ProcessEntry[];
  startup: StartupEntry[];
  remediation_note: string;
}

export interface SandboxPolicy {
  preset: "strict_offline" | "build_repo" | "browser_document";
  allow_network: boolean;
  allow_camera_mic: boolean;
  allow_clipboard: boolean;
  allow_child_processes: boolean;
  allow_admin: boolean;
  memory_limit_mb: number;
  time_limit_secs: number | null;
}

export interface SandboxInfo {
  strength: "strong_kernel_isolation" | "app_container_restricted" | "seatbelt_deprecated";
  presets: SandboxPolicy[];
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
