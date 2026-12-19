import { vi } from "vitest";

// Prevent @elgato/streamdeck's eager FileTarget logger from creating stray logs/ in cwd during unit tests.
vi.mock("@elgato/streamdeck", () => {
  class SingletonAction {
    readonly manifestId: string | undefined;
  }

  return {
    SingletonAction,
    default: {
      actions: {
        registerAction: vi.fn(),
      },
      settings: {
        getGlobalSettings: vi.fn(async () => ({})),
        setGlobalSettings: vi.fn(async () => {}),
        onDidReceiveGlobalSettings: vi.fn(() => ({ dispose: vi.fn() })),
      },
      system: {
        openUrl: vi.fn(async () => {}),
      },
      logger: {
        info: vi.fn(),
        warn: vi.fn(),
        error: vi.fn(),
      },
      connect: vi.fn(async () => {}),
    },
  };
});
