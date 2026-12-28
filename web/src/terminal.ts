const PRESETS: Record<string, string> = {
  "git status": [
    "On branch main",
    "Your branch is up to date with 'origin/main'.",
    "",
    "nothing to commit, working tree clean",
  ].join("\n"),
  "git diff --stat": [
    " src/session.ts | 12 ++++++++----",
    " 1 file changed, 8 insertions(+), 4 deletions(-)",
  ].join("\n"),
  "pytest -q": [
    "..........                                                               [100%]",
    "10 passed in 0.42s",
  ].join("\n"),
};

export const COMMAND_PRESETS = ["git status", "git diff --stat", "pytest -q"] as const;

export function runSimulatedCommand(command: string): string {
  const trimmed = command.trim();
  if (trimmed.length === 0) return "empty command";
  return (
    PRESETS[trimmed] ??
    [`$ ${trimmed}`, "rex-poc: simulated laptop shell. This demo does not execute host commands."].join(
      "\n",
    )
  );
}
