import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { SettingCard, SettingToggleRow } from "./setting-card";

afterEach(cleanup);

describe("SettingCard", () => {
  it("renders icon, title, description and children", () => {
    render(
      <SettingCard icon={<span data-testid="icon" />} title="My Title" description="My description">
        <div data-testid="body">body</div>
      </SettingCard>,
    );
    expect(screen.getByTestId("icon")).toBeTruthy();
    expect(screen.getByText("My Title")).toBeTruthy();
    expect(screen.getByText("My description")).toBeTruthy();
    expect(screen.getByTestId("body")).toBeTruthy();
  });
});

describe("SettingToggleRow", () => {
  it("renders the label and fires onCheckedChange", () => {
    const onChange = vi.fn();
    render(
      <SettingToggleRow id="x" label="Toggle me" checked={false} onCheckedChange={onChange} />,
    );
    expect(screen.getByText("Toggle me")).toBeTruthy();
    fireEvent.click(screen.getByRole("switch"));
    expect(onChange).toHaveBeenCalledWith(true);
  });

  it("renders a hint when provided", () => {
    render(
      <SettingToggleRow
        id="y"
        label="With hint"
        hint="helpful note"
        checked
        onCheckedChange={() => {}}
      />,
    );
    expect(screen.getByText("helpful note")).toBeTruthy();
  });

  it("disables the switch when disabled", () => {
    const { container } = render(
      <SettingToggleRow id="z" label="Off" checked={false} disabled onCheckedChange={() => {}} />,
    );
    const sw = container.querySelector('[role="switch"]');
    expect(sw?.getAttribute("disabled")).not.toBeNull();
  });
});
