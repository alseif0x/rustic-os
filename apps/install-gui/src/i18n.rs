// SPDX-License-Identifier: Apache-2.0
//! Bilingual Spanish/English strings and timezone catalog for the RusticOS Installer.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Es,
}

impl Lang {
    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Es => "es",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimezonePreset {
    pub id: &'static str,
    pub label: &'static str,
    pub offset_min: i32,
}

pub const TIMEZONES: [TimezonePreset; 6] = [
    TimezonePreset {
        id: "UTC",
        label: "UTC (GMT+0)",
        offset_min: 0,
    },
    TimezonePreset {
        id: "Europe/Madrid",
        label: "Europe/Madrid (UTC+1)",
        offset_min: 60,
    },
    TimezonePreset {
        id: "America/Mexico_City",
        label: "America/Mexico_City (UTC-6)",
        offset_min: -360,
    },
    TimezonePreset {
        id: "America/New_York",
        label: "America/New_York (UTC-5)",
        offset_min: -300,
    },
    TimezonePreset {
        id: "America/Buenos_Aires",
        label: "America/Buenos_Aires (UTC-3)",
        offset_min: -180,
    },
    TimezonePreset {
        id: "Asia/Tokyo",
        label: "Asia/Tokyo (UTC+9)",
        offset_min: 540,
    },
];

pub const fn step_labels(lang: Lang) -> [&'static str; 7] {
    match lang {
        Lang::Es => [
            "1. Idioma",
            "2. Teclado y Tema",
            "3. Zona Horaria",
            "4. Internet y Red",
            "5. Drivers y Apps",
            "6. Disco y Cuenta",
            "7. Instalar",
        ],
        Lang::En => [
            "1. Language",
            "2. Keyboard & Theme",
            "3. Timezone",
            "4. Internet & Net",
            "5. Drivers & Apps",
            "6. Disk & Account",
            "7. Install",
        ],
    }
}

pub const fn tr(lang: Lang, es: &'static str, en: &'static str) -> &'static str {
    match lang {
        Lang::Es => es,
        Lang::En => en,
    }
}

/// Bilingual `(title, line1, line2)` copy for the Step 0 Live RAM Mode info banner.
pub const fn live_mode_banner(lang: Lang) -> (&'static str, &'static str, &'static str) {
    match lang {
        Lang::Es => (
            "Modo Live RAM (ningun disco modificado)",
            "Pulsa \"Probar Live\" para cerrar y explorar el escritorio.",
            "Reabrelo desde Launcher -> \"Install RusticOS\".",
        ),
        Lang::En => (
            "Live RAM Mode (no disks modified)",
            "Click \"Try Live\" to close and explore the full desktop.",
            "Reopen anytime from Launcher -> \"Install RusticOS\".",
        ),
    }
}
