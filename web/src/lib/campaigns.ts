export function campaignValidationTone(state?: string | null): "success" | "warning" | "info" | "neutral" {
  switch (String(state || "").toLowerCase()) {
    case "confirmed":
      return "success";
    case "unconfirmed":
      return "warning";
    case "needs_review":
    case "candidate":
      return "info";
    default:
      return "neutral";
  }
}

export function campaignFrameworkLabel(framework: string): string {
  switch (framework.toLowerCase()) {
    case "artex":
      return "ARTEX";
    case "pentagi":
      return "PentAGI";
    case "strix":
      return "Strix";
    case "shannon":
      return "Shannon";
    case "cairn":
      return "Cairn";
    case "checkup":
      return "Checkup";
    default:
      return framework;
  }
}
