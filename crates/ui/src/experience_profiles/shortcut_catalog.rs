// SPDX-License-Identifier: Apache-2.0
//! Built-in RusticOS multi-layout shortcut catalog and protected chord tables (`#313`).

use super::KeyboardLayout;

/// One built-in entry in the RusticOS multi-layout shortcut catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortcutCatalogEntry {
    pub command_id: &'static str,
    pub native_shortcut: &'static str,
    pub name_en: &'static str,
    pub name_es: &'static str,
    pub name_de: &'static str,
    pub name_fr: &'static str,
    pub description_en: &'static str,
    pub description_es: &'static str,
    pub legacy_shortcuts: &'static [&'static str],
    pub query_aliases: &'static [&'static str],
}

impl ShortcutCatalogEntry {
    /// Localized display name for `layout`.
    pub const fn localized_name(self, layout: KeyboardLayout) -> &'static str {
        match layout {
            KeyboardLayout::Us => self.name_en,
            KeyboardLayout::IsoEs => self.name_es,
            KeyboardLayout::De => self.name_de,
            KeyboardLayout::Fr => self.name_fr,
        }
    }

    /// Localized action description for `layout`.
    pub const fn localized_description(self, layout: KeyboardLayout) -> &'static str {
        match layout {
            KeyboardLayout::IsoEs => self.description_es,
            KeyboardLayout::Us | KeyboardLayout::De | KeyboardLayout::Fr => self.description_en,
        }
    }
}

pub(super) const CATALOG: &[ShortcutCatalogEntry] = &[
    ShortcutCatalogEntry {
        command_id: "sysmon",
        native_shortcut: "Super+Escape",
        name_en: "System Monitor (Native Task Manager)",
        name_es: "Monitor del sistema (Administrador de tareas)",
        name_de: "Systemmonitor (Task-Manager)",
        name_fr: "Moniteur système (Gestionnaire de tâches)",
        description_en: "Inspect live processes, CPU/RAM usage, and safely stop runaway apps.",
        description_es: "Inspecciona procesos activos, uso de CPU/RAM y detiene aplicaciones.",
        legacy_shortcuts: &["Ctrl+Shift+Escape", "Ctrl+Alt+Escape", "Super+Alt+Escape"],
        query_aliases: &[
            "sysmon",
            "task manager",
            "system monitor",
            "activity monitor",
            "administrador de tareas",
            "monitor del sistema",
            "processes",
            "procesos",
            "task-manager",
        ],
    },
    ShortcutCatalogEntry {
        command_id: "files",
        native_shortcut: "Super+E",
        name_en: "Files",
        name_es: "Archivos",
        name_de: "Dateien",
        name_fr: "Fichiers",
        description_en: "Open the capability-scoped RusticOS file manager.",
        description_es: "Abre el gestor de archivos nativo de RusticOS.",
        legacy_shortcuts: &["Super+E", "Ctrl+Alt+F"],
        query_aliases: &[
            "files",
            "file explorer",
            "explorer",
            "finder",
            "archivos",
            "explorador de archivos",
            "dateien",
            "fichiers",
        ],
    },
    ShortcutCatalogEntry {
        command_id: "launcher",
        native_shortcut: "Super+Space",
        name_en: "Application Launcher",
        name_es: "Lanzador de aplicaciones",
        name_de: "Anwendungsstarter",
        name_fr: "Lanceur d'applications",
        description_en: "Search installed apps, settings routes, and keyboard actions offline.",
        description_es: "Busca aplicaciones, ajustes y acciones por teclado sin conexión.",
        legacy_shortcuts: &["Super+Space", "Super+S", "Alt+F2"],
        query_aliases: &[
            "launcher",
            "spotlight",
            "start menu",
            "search apps",
            "lanzador",
            "buscar aplicaciones",
            "menú inicio",
        ],
    },
    ShortcutCatalogEntry {
        command_id: "screenshot",
        native_shortcut: "PrintScreen",
        name_en: "Screenshot Capture",
        name_es: "Captura de pantalla",
        name_de: "Bildschirmfoto",
        name_fr: "Capture d'écran",
        description_en: "Capture a bounded PNG screenshot to Pictures (blocked during Trusted Prompts).",
        description_es: "Guarda una captura PNG en Imágenes (bloqueada en avisos de confianza).",
        legacy_shortcuts: &["PrintScreen", "Super+Shift+4", "Super+Shift+S"],
        query_aliases: &[
            "screenshot",
            "screen capture",
            "snip",
            "captura de pantalla",
            "recorte",
            "bildschirmfoto",
            "capture",
        ],
    },
    ShortcutCatalogEntry {
        command_id: "window_switch",
        native_shortcut: "Alt+Tab",
        name_en: "Window Switcher",
        name_es: "Cambiar de ventana",
        name_de: "Fenster wechseln",
        name_fr: "Changer de fenêtre",
        description_en: "Cycle focus across open desktop windows in z-order.",
        description_es: "Alterna el foco entre las ventanas abiertas del escritorio.",
        legacy_shortcuts: &["Alt+Tab", "Super+Tab"],
        query_aliases: &[
            "window switch",
            "switch window",
            "alt tab",
            "cambiar ventana",
            "cambiar de ventana",
        ],
    },
    ShortcutCatalogEntry {
        command_id: "lock_screen",
        native_shortcut: "Super+L",
        name_en: "Lock Session",
        name_es: "Bloquear sesión",
        name_de: "Sitzung sperren",
        name_fr: "Verrouiller la session",
        description_en: "Lock the active session and drain ephemeral views immediately.",
        description_es: "Bloquea la sesión activa y limpia vistas efímeras inmediatamente.",
        legacy_shortcuts: &["Super+L", "Ctrl+Super+Q"],
        query_aliases: &[
            "lock",
            "lock screen",
            "bloquear",
            "bloquear pantalla",
            "bloquear sesión",
        ],
    },
    ShortcutCatalogEntry {
        command_id: "settings",
        native_shortcut: "Super+I",
        name_en: "System Settings",
        name_es: "Configuración del sistema",
        name_de: "Systemeinstellungen",
        name_fr: "Paramètres système",
        description_en: "Configure accessibility, familiar layouts, complexity presets, and keymaps.",
        description_es: "Configura accesibilidad, diseños familiares, complejidad y teclado.",
        legacy_shortcuts: &["Super+I", "Super+Comma"],
        query_aliases: &[
            "settings",
            "preferences",
            "configuración",
            "ajustes",
            "preferencias",
            "einstellungen",
        ],
    },
    ShortcutCatalogEntry {
        command_id: "terminal",
        native_shortcut: "Super+T",
        name_en: "Terminal",
        name_es: "Terminal",
        name_de: "Terminal",
        name_fr: "Terminal",
        description_en: "Open a scoped interactive shell terminal.",
        description_es: "Abre una terminal interactiva de RusticOS.",
        legacy_shortcuts: &["Ctrl+Alt+T", "Super+T"],
        query_aliases: &["terminal", "console", "shell", "consola", "command prompt"],
    },
    ShortcutCatalogEntry {
        command_id: "recovery",
        native_shortcut: "Super+Alt+R",
        name_en: "Safe Recovery & Snapshots",
        name_es: "Recuperación segura e instantáneas",
        name_de: "Wiederherstellung & Snapshots",
        name_fr: "Récupération et instantanés",
        description_en: "Open manual-first RusticFS snapshot rollback and rescue diagnostics.",
        description_es: "Abre recuperación manual y reversión de instantáneas RusticFS.",
        legacy_shortcuts: &["Super+Alt+R", "Ctrl+Alt+R"],
        query_aliases: &[
            "recovery",
            "rescue",
            "rollback",
            "snapshot",
            "recuperación",
            "rescate",
            "instantánea",
        ],
    },
    ShortcutCatalogEntry {
        command_id: "approvals",
        native_shortcut: "Super+A",
        name_en: "Trust Center & Approvals",
        name_es: "Centro de confianza y aprobaciones",
        name_de: "Trust Center & Freigaben",
        name_fr: "Centre de confiance et approbations",
        description_en: "Inspect live capability grants, pending approvals, and emergency controls.",
        description_es: "Revisa permisos activos, aprobaciones pendientes y controles de emergencia.",
        legacy_shortcuts: &["Super+A", "Ctrl+Shift+A"],
        query_aliases: &[
            "approvals",
            "trust center",
            "permissions",
            "aprobaciones",
            "permisos",
            "centro de confianza",
        ],
    },
    ShortcutCatalogEntry {
        command_id: "close_window",
        native_shortcut: "Alt+F4",
        name_en: "Close Active Window",
        name_es: "Cerrar ventana activa",
        name_de: "Aktives Fenster schließen",
        name_fr: "Fermer la fenêtre active",
        description_en: "Close the currently focused client window cleanly.",
        description_es: "Cierra limpiamente la ventana enfocada actualmente.",
        legacy_shortcuts: &["Alt+F4", "Super+Q"],
        query_aliases: &["close window", "quit window", "cerrar ventana"],
    },
];

/// Returns the static catalog of built-in RusticOS native commands and legacy mappings.
pub const fn shortcut_catalog() -> &'static [ShortcutCatalogEntry] {
    CATALOG
}

/// Reserved non-overridable `ADR-0007` trusted system shortcuts.
pub(super) const RESERVED_TRUSTED_SHORTCUTS: &[(&str, &str, &str)] = &[
    (
        "Ctrl+Alt+Delete",
        "Secure Attention Sequence for recovery and lock screen",
        "ADR-0007",
    ),
    (
        "Escape",
        "Universal hardware cancel for Trusted System Prompts",
        "ADR-0007",
    ),
    (
        "Enter",
        "Hardware confirmation key for armed Trusted System Prompts",
        "ADR-0007",
    ),
    (
        "Super+Alt+Escape",
        "Hardware Emergency Stop All / Human Takeover chord",
        "ADR-0007",
    ),
    (
        "Ctrl+Alt+Enter",
        "Trusted System Prompt hardware confirmation fallback",
        "ADR-0007",
    ),
];

/// Protected assistive technology shortcuts (never silently overridden).
pub(super) const ASSISTIVE_SHORTCUTS: &[(&str, &str)] = &[
    ("Super+Alt+S", "Screen Reader toggle"),
    ("Super+Plus", "Magnifier zoom in"),
    ("Super+Minus", "Magnifier zoom out"),
    ("Super+Alt+H", "WCAG AAA High Contrast toggle"),
    ("Super+Alt+D", "Light-sensitive dark comfort profile"),
    ("Super+Alt+T", "Local semantic TTS speak-focus"),
];

/// Standard common in-app bindings flagged as `AppBinding` conflicts when reassigned globally.
pub(super) const COMMON_APP_BINDINGS: &[(&str, &str, &str)] = &[
    ("Ctrl+C", "Standard Editor / Apps", "edit.copy"),
    ("Ctrl+V", "Standard Editor / Apps", "edit.paste"),
    ("Ctrl+X", "Standard Editor / Apps", "edit.cut"),
    ("Ctrl+S", "Standard Editor / Apps", "file.save"),
    ("Ctrl+Z", "Standard Editor / Apps", "edit.undo"),
    ("Ctrl+F", "Standard Editor / Apps", "edit.find"),
    ("Ctrl+A", "Standard Editor / Apps", "edit.select_all"),
    ("Ctrl+P", "Standard Editor / Apps", "file.print"),
];

/// Safe ergonomic candidate chords used by `suggest_safe_alternatives`.
pub(super) const SAFE_ALTERNATIVE_POOL: &[&str] = &[
    "Ctrl+Alt+M",
    "Super+Shift+M",
    "Ctrl+Alt+K",
    "Super+Shift+K",
    "Ctrl+Alt+J",
    "Super+Shift+J",
    "Ctrl+Alt+B",
    "Super+Shift+B",
];
