import { useId, useState } from "react";
import { getThemePreference, type ThemePreference } from "../lib/storage";
import { chooseTheme } from "../lib/theme";

const OPTIONS: { value: ThemePreference; label: string }[] = [
  { value: "system", label: "System" },
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
];

/** Switches between the system theme, light and dark. The stored value is the preference. */
export function ThemeToggle() {
  const selectId = useId();
  const [preference, setPreference] = useState<ThemePreference>(() => getThemePreference());

  function handleChange(value: string) {
    if (value === "system" || value === "light" || value === "dark") {
      setPreference(value);
      chooseTheme(value);
    }
  }

  return (
    <div className="theme-toggle">
      <label htmlFor={selectId}>Theme</label>
      <select
        id={selectId}
        value={preference}
        onChange={(event) => handleChange(event.target.value)}
      >
        {OPTIONS.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </div>
  );
}
