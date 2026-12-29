import type { SVGProps } from "react";

/**
 * Check-mark button icon from SVG Repo (id 95907).
 * https://www.svgrepo.com/svg/95907/check-mark-button
 */
export function CheckMarkButtonIcon({ className, ...props }: SVGProps<SVGSVGElement>) {
  return (
    <svg
      viewBox="0 0 369.946 369.946"
      width="1em"
      height="1em"
      fill="currentColor"
      className={className}
      aria-hidden="true"
      focusable="false"
      {...props}
    >
      <path d="M184.973,0C82.981,0,0,82.975,0,184.973s82.981,184.973,184.973,184.973s184.973-82.975,184.973-184.973S286.965,0,184.973,0z M150.777,263.873l-66.125-66.125l8.437-8.437l57.688,57.688l125.561-125.561l8.437,8.437L150.777,263.873z" />
    </svg>
  );
}
