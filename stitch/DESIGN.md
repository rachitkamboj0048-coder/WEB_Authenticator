```markdown
# Design System Strategy: The Sentinel Aesthetic

## 1. Overview & Creative North Star
**The Creative North Star: "The Digital Obsidian"**

This design system rejects the "SaaS-standard" white-and-blue template in favor of a high-fidelity, editorial approach to cybersecurity. We are building "The Digital Obsidian"—a workspace that feels like a precision instrument carved from dark glass. 

The system moves beyond simple grids by utilizing **Intentional Asymmetry** and **Tonal Depth**. Instead of boxing information into rigid rows, we use overlapping "glass" planes and radical shifts in typography scale to guide the eye. This creates an environment of "Quiet Authority," where the tool feels less like a dashboard and more like a high-end analysis terminal.

---

## 2. Colors & Surface Architecture

The color strategy is rooted in the concept of "The Void and the Light." We use a deep, light-absorbent background (`surface`) to make our high-tech cyans and security greens pop with luminous energy.

### The "No-Line" Rule
**Explicit Instruction:** Designers are prohibited from using 1px solid borders for sectioning or containment. 
Boundaries must be defined solely through background color shifts. For example, a `surface-container-low` section sitting on a `surface` background provides all the definition needed. If you feel the urge to draw a line, use a 24px–48px vertical gap (white space) instead.

### Surface Hierarchy & Nesting
Treat the UI as a physical stack of semi-transparent layers. 
- **Base Layer:** `surface` (#10141a) or `surface-container-lowest` (#0a0e14).
- **Secondary Workspace:** `surface-container` (#1c2026).
- **Interactive Planes:** `surface-container-high` (#262a31).
- **Active Modals:** `surface-bright` (#353940).

### The "Glass & Gradient" Rule
To achieve a "bespoke" feel, use **Glassmorphism** for all floating panels. 
- **Spec:** Apply `surface-container-lowest` at 60% opacity with a `backdrop-filter: blur(20px)`. 
- **Signature Textures:** For main CTAs and security status indicators, use a subtle linear gradient: `primary` (#e9feff) transitioning to `primary-container` (#00f5ff) at a 135-degree angle. This adds a "lithographic" soul to the interface that flat colors cannot mimic.

---

## 3. Typography

The typographic system pairs the utilitarian precision of **Inter** with the architectural, wide-set personality of **Space Grotesk**.

*   **Display (Space Grotesk):** Large-scale, low-tracking (letter-spacing: -0.02em). These are the "headlines of record"—authoritative and modern.
*   **Body (Inter):** High-readability, optimized for technical data. Use `body-md` for standard analysis text and `body-sm` for dense logs.
*   **Hierarchy as Brand:** Use `display-lg` (3.5rem) juxtaposed directly against `label-sm` (0.6875rem) to create a sophisticated, high-contrast editorial look. This "Large-vs-Tiny" dynamic is the hallmark of premium digital design.

---

## 4. Elevation & Depth

We convey hierarchy through **Tonal Layering** rather than structural geometry.

### The Layering Principle
Stacking tiers creates natural "lift." A `surface-container-highest` card placed on a `surface-container-low` background creates a perceived elevation of 4dp without a single shadow pixel.

### Ambient Shadows
For "Floating" elements (like primary action buttons):
- **Diffusion:** Shadows must be ultra-diffused. Use a blur radius of 30px–50px.
- **Opacity:** Keep opacity between 4% and 8%.
- **Coloring:** Never use black. Use `on-surface` (#dfe2eb) as the shadow tint to simulate light refracting through a dark environment.

### The "Ghost Border" Fallback
If accessibility requirements demand a border, use a **Ghost Border**:
- **Token:** `outline-variant` (#3a494a).
- **Execution:** Set opacity to 15%. It should feel like a suggestion of an edge, not a containment wall.

---

## 5. Components

### Floating Buttons
- **Primary:** `primary` background, `on-primary` text. Use `rounded-md` (0.375rem). Apply the "Ambient Shadow" spec. On hover, transition the background to `primary-fixed-dim`.
- **Security Action (Tertiary):** Use `tertiary-container` (#3bfc89) for "Safe" actions. It should glow slightly with a `0 0 15px` outer-glow using the same color at 30% opacity.

### Analysis Cards
- **Construction:** No borders. Background: `surface-container-low`.
- **Interaction:** On hover, shift background to `surface-container-high`. Do not use "lift" animations; use "depth" color shifts.

### Input Fields
- **State:** `surface-container-highest` background. 
- **Active State:** Instead of a thick border, use a 2px bottom-accent-line of `primary-fixed`. 

### Data Lists
- **Rule:** **Forbidden Divider Lines.** 
- **Separation:** Use a alternating background shift (`surface` vs `surface-container-lowest`) or purely vertical padding.

### Security Status Chips
- **High-Tech Treatment:** Use `tertiary` (#ecffea) text on a `on-tertiary-container` (#007036) background. Apply a `9999px` (full) radius.

---

## 6. Do's and Don'ts

### Do
- **DO** use "Breathing Room." If a component feels crowded, double the padding. 
- **DO** overlap elements. Let a glass "floating" button slightly overlap a section transition to create depth.
- **DO** use monochromatic color shifts. A transition from `surface-dim` to `surface-bright` is more sophisticated than adding a new color.

### Don't
- **DON'T** use 100% opaque borders. They kill the "Glass" illusion.
- **DON'T** use standard "Drop Shadows." They feel like 2015-era UI. Use our "Ambient Shadow" spec.
- **DON'T** use sharp corners for everything. Follow the `roundedness` scale religiously—mostly `md` (0.375rem) for a balance of tech and soft approachability.
- **DON'T** use icons without context. In a security tool, icons are secondary to the crisp, professional typography.