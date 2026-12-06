"use client";

import { useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { toast } from "sonner";
import { AppDialog } from "@/components/ui/AppDialog";
import { Banner } from "@/components/ui/Banner";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import {
  BAN_DURATION_UNITS,
  banAmountToDuration,
  describeBanMinutes,
  parseBanDuration,
  type BanDurationUnit,
} from "@/src/lib/crowdsec/ban-duration";
import { banCrowdSecAction, type BanInput } from "../actions";

/** Quick picks; any number and unit can be typed instead. */
const PRESETS: { amount: number; unit: BanDurationUnit; label: string }[] = [
  { amount: 1, unit: "h", label: "1 hour" },
  { amount: 4, unit: "h", label: "4 hours" },
  { amount: 1, unit: "d", label: "1 day" },
  { amount: 7, unit: "d", label: "7 days" },
  { amount: 30, unit: "d", label: "30 days" },
  { amount: 1, unit: "y", label: "1 year" },
];

/** Adds a botnet protection decision for an address or range. A whitelisted address needs a second confirmation. */
export function BanDialog({ initialTarget = "", onClose }: { initialTarget?: string; onClose: () => void }) {
  const router = useRouter();
  const [input, setInput] = useState<Omit<BanInput, "duration">>({ target: initialTarget, type: "ban", reason: "" });
  const [amount, setAmount] = useState("4");
  const [unit, setUnit] = useState<BanDurationUnit>("h");
  const [whitelisted, setWhitelisted] = useState<string | null>(null);
  const [pending, start] = useTransition();

  const duration = banAmountToDuration(Number(amount.replace(",", ".")), unit);
  const minutes = duration ? parseBanDuration(duration) : null;

  const submit = () => {
    if (!duration || minutes === null) {
      toast.error("Enter a duration from 1 minute to 10 years");
      return;
    }
    start(async () => {
      const result = await banCrowdSecAction({ ...input, duration, bypassWhitelist: whitelisted !== null });
      if (result.ok) {
        toast.success(`${input.type === "ban" ? "Banned" : "Decision added for"} ${input.target.trim()} for ${describeBanMinutes(minutes)}`);
        router.refresh();
        onClose();
        return;
      }
      if (result.error.includes("is whitelisted")) setWhitelisted(result.error);
      else toast.error(result.error);
    });
  };

  return (
    <AppDialog
      open
      onClose={onClose}
      title="Add a botnet decision"
      maxWidth="md"
      submitLabel={whitelisted ? "Ban anyway" : "Add decision"}
      onSubmit={submit}
      isSubmitting={pending}
    >
      <div className="flex flex-col gap-3 text-[13px]">
        <label className="flex flex-col gap-1 font-medium">
          IP address or CIDR range
          <Input
            className="num"
            autoFocus
            value={input.target}
            onChange={(e) => {
              setWhitelisted(null);
              setInput({ ...input, target: e.target.value });
            }}
            placeholder="203.0.113.7 or 203.0.113.0/24"
          />
        </label>
        <label className="flex flex-col gap-1 font-medium">
          Type
          <select
            className="h-9 rounded-md border border-line2 bg-panel px-2"
            value={input.type}
            onChange={(e) => setInput({ ...input, type: e.target.value as BanInput["type"] })}
          >
            <option value="ban">Ban (403)</option>
            <option value="throttle">Throttle (429)</option>
            <option value="captcha">Captcha (served as 403)</option>
          </select>
        </label>
        <fieldset className="flex flex-col gap-1.5">
          <legend className="mb-1 font-medium">Duration</legend>
          <div className="flex gap-2">
            <Input
              className="num w-28"
              type="number"
              inputMode="decimal"
              min={1}
              step="any"
              aria-label="Duration amount"
              value={amount}
              onChange={(e) => setAmount(e.target.value)}
            />
            <select
              className="h-9 flex-1 rounded-md border border-line2 bg-panel px-2"
              aria-label="Duration unit"
              value={unit}
              onChange={(e) => setUnit(e.target.value as BanDurationUnit)}
            >
              {BAN_DURATION_UNITS.map((entry) => (
                <option key={entry.value} value={entry.value}>
                  {entry.label}
                </option>
              ))}
            </select>
          </div>
          <div className="flex flex-wrap gap-1.5" aria-label="Quick durations">
            {PRESETS.map((preset) => {
              const active = Number(amount) === preset.amount && unit === preset.unit;
              return (
                <button
                  key={preset.label}
                  type="button"
                  onClick={() => {
                    setAmount(String(preset.amount));
                    setUnit(preset.unit);
                  }}
                  className={cn(
                    "h-7 rounded-full border px-2.5 text-xs",
                    active ? "border-brand bg-brand-tint font-medium" : "border-line2 hover:bg-raise"
                  )}
                  aria-pressed={active}
                >
                  {preset.label}
                </button>
              );
            })}
          </div>
          <span className={cn("text-xs", minutes === null ? "text-bad" : "text-muted-foreground")}>
            {minutes === null ? "Enter a duration from 1 minute to 10 years." : `Blocked for ${describeBanMinutes(minutes)}.`}
          </span>
        </fieldset>
        <label className="flex flex-col gap-1 font-medium">
          Reason
          <Input value={input.reason} maxLength={500} onChange={(e) => setInput({ ...input, reason: e.target.value })} placeholder="Manual ban from the dashboard" />
        </label>
        <p className="text-muted-foreground">The ban takes effect at the next decision pull (the pull interval in the Botnet settings).</p>
        {whitelisted && <Banner tone="warn">{whitelisted}.</Banner>}
      </div>
    </AppDialog>
  );
}
