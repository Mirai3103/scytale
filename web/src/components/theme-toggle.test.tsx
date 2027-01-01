import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { getThemePreference, setThemePreference } from "../lib/storage";
import { ThemeToggle } from "./theme-toggle";

describe("ThemeToggle", () => {
  it("starts on the system preference and switches to dark and light", async () => {
    const user = userEvent.setup();
    render(<ThemeToggle />);

    const select = screen.getByLabelText("Theme");
    expect(select).toHaveValue("system");

    await user.selectOptions(select, "dark");
    expect(select).toHaveValue("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(getThemePreference()).toBe("dark");

    await user.selectOptions(select, "light");
    expect(select).toHaveValue("light");
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(getThemePreference()).toBe("light");
  });

  it("shows the stored preference on load", () => {
    setThemePreference("dark");
    render(<ThemeToggle />);
    expect(screen.getByLabelText("Theme")).toHaveValue("dark");
  });
});
