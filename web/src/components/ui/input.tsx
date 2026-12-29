import * as React from "react";
import { cn } from "@/lib/utils";

const fieldBase =
  "flex w-full rounded-[8px] border border-border-strong bg-panel px-3 text-[12.5px] text-foreground transition-all duration-150 placeholder:text-muted-2 hover:border-border-strong " +
  "focus-visible:border-[#008efa] focus-visible:outline-none focus-visible:ring-[3px] focus-visible:ring-[#008efa]/16 disabled:cursor-not-allowed disabled:opacity-50";

const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  ({ className, type, ...props }, ref) => (
    <input type={type} ref={ref} className={cn(fieldBase, "h-9 py-1 font-mono", className)} {...props} />
  ),
);
Input.displayName = "Input";

export { Input };
