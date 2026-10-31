import { cn } from "@/lib/utils";

export function ForgeMark({ className }: { className?: string }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      aria-hidden="true"
      role="presentation"
      focusable="false"
      className={cn("size-5 shrink-0", className)}
    >
      <path
        fill="#DF5E3A"
        fillRule="evenodd"
        d="M16 2h32a14 14 0 0 1 14 14v32a14 14 0 0 1-14 14H16A14 14 0 0 1 2 48V16A14 14 0 0 1 16 2Zm-4 10v40h12V36h12v-8H24v-4h24V12H12Z"
      />
    </svg>
  );
}
