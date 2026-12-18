import { defineConfig } from "vitest/config";

// Live tests call the Claude API, so they need credentials and cost money.
const live = process.env.GATE_LIVE_TESTS === "1";
// Container tests need Docker, the kit image and vulnerability data, so they have their own command.
const container = process.env.GATE_CONTAINER_TESTS === "1";
export default defineConfig({
  test: live
    ? { include: ["test/**/*.live.ts"], testTimeout: 600_000 }
    : container
    ? { include: ["test/**/*.container.ts"], testTimeout: 300_000, hookTimeout: 60_000 }
    : { include: ["test/**/*.test.ts"] },
});
