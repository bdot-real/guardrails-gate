import { defineConfig } from "vitest/config";

// Container tests need Docker, the kit image and vulnerability data, so they have their own command.
const container = process.env.GATE_CONTAINER_TESTS === "1";
export default defineConfig({
  test: container
    ? { include: ["test/**/*.container.ts"], testTimeout: 300_000, hookTimeout: 60_000 }
    : { include: ["test/**/*.test.ts"] },
});
