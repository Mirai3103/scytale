import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { getThemePreference, setThemePreference } from "../lib/storage";
import { ThemeToggle } from "./theme-toggle";

function themeGroup() {
  return screen.getByRole("group", { name: "Theme" });
}

describe("ThemeToggle", () => {
  it("starts on the system preference and switches to dark and light", async () => {
    const user = userEvent.setup();
    render(<ThemeToggle />);

    expect(themeGroup().querySelector('[aria-pressed="true"]')).toHaveTextContent("System");

    await user.click(screen.getByRole("button", { name: "Dark" }));
    expect(screen.getByRole("button", { name: "Dark" })).toHaveAttribute("aria-pressed", "true");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(document.documentElement).toHaveClass("dark");
    expect(getThemePreference()).toBe("dark");

    await user.click(screen.getByRole("button", { name: "Light" }));
    expect(screen.getByRole("button", { name: "Light" })).toHaveAttribute("aria-pressed", "true");
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(document.documentElement).not.toHaveClass("dark");
    expect(getThemePreference()).toBe("light");
  });

  it("shows the stored preference on load", () => {
    setThemePreference("dark");
    render(<ThemeToggle />);
    expect(screen.getByRole("button", { name: "Dark" })).toHaveAttribute("aria-pressed", "true");
  });
});
