/**
 * The only names a submitter or the AI reviewer can use for a system. R4 compares the two lists, so free
 * text ("CRM", "Salesforce") would raise a conflict over wording.
 */
export const SYSTEMS = {
  ai_service: "an AI model or AI API",
  calendar: "calendars or meetings",
  chat: "workplace chat",
  crm: "customer relationship management",
  database: "a database server (not a local file)",
  document_store: "shared drives and document management",
  email: "sending or reading email",
  finance: "accounting, billing or payments",
  hr: "people and payroll records",
  other: "any other service reached over a network",
} as const;
export type System = keyof typeof SYSTEMS;
export const SYSTEM_NAMES = Object.keys(SYSTEMS) as [System, ...System[]];
