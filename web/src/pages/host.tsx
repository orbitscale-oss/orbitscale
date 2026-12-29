import { useParams } from "react-router-dom";
import { HostDetail } from "@/components/host-detail";

export function HostPage() {
  const { ip = "" } = useParams();
  return <HostDetail ip={decodeURIComponent(ip)} />;
}
