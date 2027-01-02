import { useId, useState } from "react";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { getThemePreference, type ThemePreference } from "@/lib/storage";
import { chooseTheme } from "@/lib/theme";

const OPTIONS: { value: ThemePreference; label: string }[] = [
  { value: "system", label: "System" },
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
];

function isThemePreference(value: string): value is ThemePreference {
  return value === "system" || value === "light" || value === "dark";
}

/** Switches between the system theme, light and dark. The stored value is the preference. */
export function ThemeToggle() {
  const labelId = useId();
  const [preference, setPreference] = useState<ThemePreference>(() => getThemePreference());

  function handleValueChange(values: string[]) {
    const next = values[0];
    if (next !== undefined && isThemePreference(next)) {
      setPreference(next);
      chooseTheme(next);
    }
  }

  return (
    <div className="flex items-center gap-2">
      <span id={labelId} className="text-sm text-muted-foreground">
        Theme
      </span>
      <ToggleGroup
        aria-labelledby={labelId}
        value={[preference]}
        onValueChange={handleValueChange}
        variant="outline"
        size="sm"
      >
        {OPTIONS.map((option) => (
          <ToggleGroupItem
            key={option.value}
            value={option.value}
            className="min-h-11 text-foreground md:min-h-7"
          >
            {option.label}
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
    </div>
  );
}
