import { expect, it } from "vitest";
import {
  DESKTOP_ONLY_TOOLS,
  TOOL_DISPLAY_NAMES,
  TOOL_NAMES,
} from "@/components/apps/useToolManagement";
import backendTools from "./tools.json";

// tools.json 由后端测试 tools_match_shared_fixture 从 TOOLS 生成：
// CLI 工具与后端一一对应；仅桌面分发的入口单独验证，不进入 CLI 安装目录。
it("manages the same CLI tools under the same names as the backend", () => {
  expect(
    Object.fromEntries(
      TOOL_NAMES.filter((tool) => !DESKTOP_ONLY_TOOLS.has(tool)).map((tool) => [
        tool,
        TOOL_DISPLAY_NAMES[tool],
      ]),
    ),
  ).toEqual(backendTools);
});

it("keeps ZCode as a desktop-only entry outside the backend CLI catalog", () => {
  expect([...DESKTOP_ONLY_TOOLS]).toEqual(["zcode"]);
  expect(TOOL_NAMES).toContain("zcode");
  expect(TOOL_DISPLAY_NAMES.zcode).toBe("ZCode");
  expect(backendTools).not.toHaveProperty("zcode");
});
