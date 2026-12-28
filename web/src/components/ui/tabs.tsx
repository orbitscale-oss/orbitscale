import * as React from "react";
import * as TabsPrimitive from "@radix-ui/react-tabs";
import { cn } from "@/lib/utils";

const Tabs = TabsPrimitive.Root;

/**
 * Segmented control with a gliding white thumb, mirroring the
 * tab-glide motion: transform/width eased with
 * cubic-bezier(.22,1,.36,1) over 320ms.
 */
const TabsList = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.List>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.List>
>(({ className, ...props }, ref) => {
  const listRef = React.useRef<HTMLDivElement | null>(null);
  const [thumb, setThumb] = React.useState<{ x: number; y: number; w: number; h: number } | null>(null);

  React.useLayoutEffect(() => {
    const list = listRef.current;
    if (!list) return;
    const measure = () => {
      const active = list.querySelector<HTMLElement>('[data-state="active"]');
      if (!active) {
        setThumb(null);
        return;
      }
      const listBox = list.getBoundingClientRect();
      const box = active.getBoundingClientRect();
      setThumb({
        x: box.left - listBox.left,
        y: box.top - listBox.top,
        w: box.width,
        h: box.height,
      });
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(list);
    const mo = new MutationObserver(measure);
    mo.observe(list, { attributes: true, attributeFilter: ["data-state"], subtree: true });
    return () => {
      ro.disconnect();
      mo.disconnect();
    };
  }, []);

  return (
    <TabsPrimitive.List
      ref={(node) => {
        listRef.current = node;
        if (typeof ref === "function") ref(node);
        else if (ref) ref.current = node;
      }}
      className={cn("relative inline-flex items-center gap-0.5 rounded-[10px] bg-panel-2 p-[3px]", className)}
      {...props}
    >
      {thumb && (
        <span
          aria-hidden
          className="tab-glide-thumb"
          style={{ transform: `translate(${thumb.x - 3}px, ${thumb.y - 3}px)`, width: thumb.w, height: thumb.h }}
        />
      )}
      {props.children}
    </TabsPrimitive.List>
  );
});
TabsList.displayName = TabsPrimitive.List.displayName;

const TabsTrigger = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.Trigger>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.Trigger>
>(({ className, ...props }, ref) => (
  <TabsPrimitive.Trigger
    ref={ref}
    className={cn(
      "relative z-[1] inline-flex h-[26px] items-center rounded-[8px] px-3 font-medium text-[11.5px] text-muted transition-colors duration-150 hover:text-foreground data-[state=active]:text-foreground",
      className,
    )}
    {...props}
  />
));
TabsTrigger.displayName = TabsPrimitive.Trigger.displayName;

const TabsContent = React.forwardRef<
  React.ElementRef<typeof TabsPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof TabsPrimitive.Content>
>(({ className, ...props }, ref) => <TabsPrimitive.Content ref={ref} className={cn("mt-3", className)} {...props} />);
TabsContent.displayName = TabsPrimitive.Content.displayName;

export { Tabs, TabsList, TabsTrigger, TabsContent };
