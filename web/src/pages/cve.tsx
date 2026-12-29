import { useParams } from "react-router-dom";
import { CVEDetail } from "@/components/cve-detail";

export function CVEPage() {
  const { id = "" } = useParams();
  return <CVEDetail id={decodeURIComponent(id)} />;
}
