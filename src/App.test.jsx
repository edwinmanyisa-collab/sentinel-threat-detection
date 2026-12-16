import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import App from "./App";

describe("App", () => {
  it("renders the security dashboard and scanner", () => {
    render(<App />);
    expect(screen.getByText("Threat overview")).toBeInTheDocument();
    expect(screen.getByText("Analyze an indicator")).toBeInTheDocument();
  });
});
