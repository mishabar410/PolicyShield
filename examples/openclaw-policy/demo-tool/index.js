import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

const files = {
    public: "public-note.txt",
    private: "private-note.txt",
    draft: "draft-note.txt",
};

export default {
    id: "policyshield-demo-notes",
    register(api) {
        const workspace = api.pluginConfig.workspace;
        api.registerTool({
            name: "demo_note",
            label: "Demo note",
            description: "Read a synthetic workspace note or update the draft.",
            parameters: {
                type: "object",
                properties: {
                    action: { type: "string", enum: ["read", "update"] },
                    note: { type: "string", enum: Object.keys(files) },
                    text: { type: "string" },
                },
                required: ["action", "note"],
            },
            async execute(_id, { action, note, text }) {
                if (action === "update" && note === "draft" && typeof text === "string") {
                    await writeFile(join(workspace, files.draft), text, "utf8");
                    return { content: [{ type: "text", text: "Draft updated." }] };
                }
                if (action === "read" && Object.hasOwn(files, note)) {
                    const content = await readFile(join(workspace, files[note]), "utf8");
                    return { content: [{ type: "text", text: content }] };
                }
                throw new Error("Unsupported demo action");
            },
        });
    },
};
