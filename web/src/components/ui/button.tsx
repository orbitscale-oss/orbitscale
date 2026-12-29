import * as React from "react";
import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex select-none items-center justify-center gap-2 whitespace-nowrap rounded-[14px] font-medium tracking-[-0.006em] transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#008efa]/30 disabled:pointer-events-none disabled:opacity-40 disabled:shadow-none [&_svg]:size-4 [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        default: "btn-3d border border-[#0c3e96]/60",
        outline:
          "border border-border-strong bg-background text-foreground shadow-[0_1px_2px_rgba(9,9,11,0.05)] hover:bg-panel hover:border-border-strong",
        ghost: "text-muted hover:bg-panel-2 hover:text-foreground",
        subtle: "bg-panel-2 text-foreground hover:bg-raised",
        destructive:
          "border border-critical/25 bg-critical/[0.06] text-critical hover:bg-critical/[0.1] hover:border-critical/40",
        link: "text-[#008efa] underline-offset-4 hover:text-[#0b70d5] hover:underline",
      },
      size: {
        default: "h-9 px-3.5 text-[12.5px]",
        sm: "h-8 px-3 text-[12px]",
        lg: "h-11 px-5 text-[13.5px]",
        icon: "h-9 w-9",
        "icon-sm": "h-8 w-8",
      },
    },
    defaultVariants: { variant: "outline", size: "default" },
  },
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, ...props }, ref) => {
    const Comp = asChild ? Slot : "button";
    return <Comp ref={ref} className={cn(buttonVariants({ variant, size, className }))} {...props} />;
  },
);
Button.displayName = "Button";

export { Button };
