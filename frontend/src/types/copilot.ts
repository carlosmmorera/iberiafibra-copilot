export type CopilotMode = "SHADOW_COPILOT" | "TACTICAL_DELEGATION";
export type OperatorRole = "tier1_operator" | "supervisor";
export type CardSeverity = "INFO" | "WARNING" | "CRITICAL";
export type VoiceChannelState = "CONNECTING" | "CONNECTED" | "RECONNECTING" | "DEGRADED";

export interface SubscriberProfile {
  dni: string;
  fullName: string;
  segment: string;
  activePlan: string;
  arpuEur: number;
  tenureMonths: number;
  ontRxDbm: number;
  ftthIncidents30d: number;
  returnedBills: number;
  oltNode: string;
  scenarioHint: string;
}

export interface TacticalCardItem {
  id: string;
  timestamp: string;
  severity: CardSeverity;
  title: string;
  body: string;
  claimKey?: string;
  requiresSupervisor?: boolean;
  sourceLayer: "ADK + A2A + MCP" | "MODEL ARMOR" | "PCI-DSS GUARD" | "VOICE BFF";
}

export interface ArchitectureHop {
  id: string;
  label: string;
  tech: string;
  status: "IDLE" | "ACTIVE" | "WARN" | "BLOCKED";
  detail: string;
}