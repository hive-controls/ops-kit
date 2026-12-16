---
name: ui-verify
description: Iterative visual critique-and-fix loop (render live UI, screenshot, critique layout/contrast/overflow, fix top defects, re-verify for 3-5 cycles).
---

# UI Visual Verify

Refine rendered frontend/UI changes by inspecting real visual output instead of guessing from code.

## Loop (3-cycle floor, 5-cycle cap)
1. **Render & capture:** Start or open the target screen in a real browser/webview and capture a fresh screenshot at desktop and mobile viewports (plus interactive states touched by the change).
2. **Critique:** Inspect each screenshot for:
   - Broken alignment, clipped text, horizontal overflow, or overlapping controls
   - Low contrast, illegible labels, inconsistent spacing, or muddy visual hierarchy
   - Unintended empty states, loading flicker, or dead/misaligned affordances
3. **Fix & re-render:** Fix the top 2–4 highest-impact defects cleanly, reload, and capture fresh screenshots.
4. **Stop criteria:** Complete at least **3** critique cycles (unless literally zero visual changes remain after verification) and stop at **5** cycles or once layout, hierarchy, and contrast look crisp with zero regressions.
