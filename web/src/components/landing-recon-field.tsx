import { useEffect, useRef } from "react";

/**
 * Animated halftone "recon field" for the public landing page.
 * A flowing dot grid with pointer response.
 * Canvas 2D so it stays light enough to run behind the whole hero.
 */
export function ReconField({ className = "" }: { className?: string }) {
  const ref = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let width = 0;
    let height = 0;
    let raf = 0;
    let visible = true;
    const start = performance.now();
    const pointer = { x: -9999, y: -9999, active: false };

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      width = Math.max(1, rect.width);
      height = Math.max(1, rect.height);
      const mobile = width < 640;
      const dpr = Math.min(mobile ? 1.25 : 1.75, window.devicePixelRatio || 1);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const draw = (now: number) => {
      const t = (now - start) / 1000;
      ctx.clearRect(0, 0, width, height);
      const spacing = width < 640 ? 18 : width < 1100 ? 18 : 20;
      const cols = Math.ceil(width / spacing) + 1;
      const rows = Math.ceil(height / spacing) + 1;
      const normal = new Path2D();
      const hot = new Path2D();

      for (let gy = 0; gy < rows; gy++) {
        for (let gx = 0; gx < cols; gx++) {
          const px = gx * spacing;
          const py = gy * spacing;
          const u = px / width;
          const v = py / height;

          let n =
            0.55 * Math.sin(u * 7.4 + t * 0.33 + Math.sin(v * 4.2 - t * 0.2) * 1.15) +
            0.48 * Math.sin(v * 8.6 - t * 0.27 + Math.cos(u * 3.8 + t * 0.16) * 1.25) +
            0.34 * Math.sin((u + v) * 6.4 + t * 0.21) +
            0.26 * Math.sin((u - v) * 9.6 - t * 0.17);
          let intensity = Math.max(0, Math.min(1, (n + 1.25) / 2.5));
          const edge = Math.min(1, u * 5, (1 - u) * 5) * Math.min(1, v * 6, (1 - v) * 6);
          intensity *= edge;

          let energy = 0;

          if (pointer.active) {
            const pd = Math.hypot(px - pointer.x, py - pointer.y);
            if (pd < 170) energy += Math.pow(1 - pd / 170, 2) * 1.6;
          }

          const r = 0.35 + Math.pow(intensity, 1.5) * 2.0 + energy * 1.7;
          if (r < 0.55 || (intensity < 0.06 && energy < 0.05)) continue;
          const target = energy > 0.6 ? hot : normal;
          target.moveTo(px + r, py);
          target.arc(px, py, r, 0, Math.PI * 2);
        }
      }

      ctx.fillStyle = "rgba(236, 233, 224, 0.34)";
      ctx.fill(normal);
      ctx.fillStyle = "rgba(112, 178, 255, 0.85)";
      ctx.fill(hot);
    };

    const onMove = (event: PointerEvent) => {
      // Touch scrolling should never trigger layout reads on every pointer move.
      if (event.pointerType === "touch" || !visible) return;
      const rect = canvas.getBoundingClientRect();
      pointer.x = event.clientX - rect.left;
      pointer.y = event.clientY - rect.top;
      pointer.active =
        pointer.x >= 0 && pointer.y >= 0 && pointer.x <= rect.width && pointer.y <= rect.height;
    };
    const onLeave = () => {
      pointer.active = false;
    };

    resize();

    let resizeRaf = 0;
    const scheduleResize = () => {
      if (resizeRaf) return;
      resizeRaf = requestAnimationFrame(() => {
        resizeRaf = 0;
        resize();
        if (reduce) draw(start);
      });
    };

    if (reduce) {
      draw(start);
      window.addEventListener("resize", scheduleResize);
      return () => window.removeEventListener("resize", scheduleResize);
    }

    let lastDraw = 0;
    const frame = (now: number) => {
      const minFrame = width < 640 ? 50 : 33;
      if (visible && !document.hidden && now - lastDraw >= minFrame) {
        lastDraw = now;
        draw(now);
      }
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);

    const observer = new IntersectionObserver(
      (entries) => {
        visible = entries[0]?.isIntersecting ?? true;
      },
      { threshold: 0 },
    );
    observer.observe(canvas);

    window.addEventListener("resize", scheduleResize);
    canvas.addEventListener("pointermove", onMove, { passive: true });
    canvas.addEventListener("pointerleave", onLeave);

    return () => {
      cancelAnimationFrame(raf);
      if (resizeRaf) cancelAnimationFrame(resizeRaf);
      observer.disconnect();
      window.removeEventListener("resize", scheduleResize);
      canvas.removeEventListener("pointermove", onMove);
      canvas.removeEventListener("pointerleave", onLeave);
    };
  }, []);

  return <canvas ref={ref} aria-hidden="true" className={className} />;
}
