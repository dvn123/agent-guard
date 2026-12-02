// OpenCode wiring for Agent Guard, loaded from ~/.config/opencode/plugins/
// agent-guard/: OpenCode resolves a plugin directory's server entry to
// server.js before index.js, which is the Pi extension.
//
// A throw from the pre-call or prompt hook rejects that operation, and its
// message becomes the error shown to the model or user. OpenCode has no plugin
// path to the native ask prompt.

import { createGuard, errorText, resultText } from "./guard.js";

const guard = createGuard("opencode");

export default {
  id: "agent-guard",

  async setup(ctx) {
    const cwd = ctx.location?.directory;

    if (ctx.session?.hook) {
      await ctx.session.hook("prompt", async (event) => {
        const attachments = (event.prompt?.files ?? []).map(({ uri, name, description }) => ({
          uri,
          name,
          description,
        }));
        const reason = await guard.promptBlockReason({
          prompt: event.prompt?.text ?? "",
          attachments,
          cwd,
        });
        if (reason !== undefined) throw new Error(reason);
      });
    }

    await ctx.tool.hook("execute.before", async (event) => {
      const reason = await guard.blockReason({ toolName: event.tool, input: event.input, cwd });
      if (reason !== undefined) throw new Error(reason);
    });

    await ctx.tool.hook("execute.after", async (event) => {
      if (event.status !== "completed") {
        const replacement = await guard.outputReplacement({
          toolName: event.tool,
          input: event.input,
          output: errorText(event.error),
        });
        if (replacement === undefined) return;
        event.error = {
          ...(event.error && typeof event.error === "object" ? event.error : {}),
          message: replacement,
          error: undefined,
          metadata: undefined,
        };
        return;
      }

      const replacement = await guard.outputReplacement({
        toolName: event.tool,
        input: event.input,
        output: resultText(event.result?.content, event.result?.output, event.result?.metadata),
      });
      if (replacement === undefined) return;
      // Replace the typed value and drop metadata as well as the visible parts
      // so the original text cannot survive in structured tool output.
      event.result = {
        ...event.result,
        output: replacement,
        content: [{ type: "text", text: replacement }],
        metadata: undefined,
      };
    });
  },
};
