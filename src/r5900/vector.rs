// Modified by APIzero for ZDA. See NOTICE.
//! Packed integer operations and the VU0 macro instruction space.

use super::{Decoded, Word, effect, gpr, gpr_effect, product};
use crate::mips::register_mask;

pub(super) fn mmi(w: Word) -> Option<Decoded> {
    let rs = w.rs();
    let rt = w.rt();
    let rd = w.rd();
    let sh = w.sa();
    let function = w.function();
    if sh == 0 {
        let name = match function {
            0 => Some("madd"),
            1 => Some("maddu"),
            0x18 => Some("mult1"),
            0x19 => Some("multu1"),
            0x20 => Some("madd1"),
            0x21 => Some("maddu1"),
            _ => None,
        };
        if let Some(name) = name {
            return Some(product(name, w));
        }
    }
    if let Some(op) = super::packed::R5900PackedOp::decode(w.0) {
        return Some(op.disassemble(w));
    }
    if let Some(op) = super::accumulator::R5900AccumulatorOp::decode(w.0) {
        return Some(op.disassemble(w));
    }
    let code = w.0 & 0x7ff;
    let n = match code {
        0x489 => "pand",
        0x4c9 => "pxor",
        0x4a9 => "por",
        0x4e9 => "pnor",
        0x010 | 0x012 if rs == 0 && rt == 0 => {
            let name = if code == 0x010 { "mfhi1" } else { "mflo1" };
            return Some(effect(format!("{name} {}", gpr(rd)), 0, register_mask(rd)));
        }
        0x011 | 0x013 if rd == 0 && rt == 0 => {
            let name = if code == 0x011 { "mthi1" } else { "mtlo1" };
            return Some(effect(format!("{name} {}", gpr(rs)), register_mask(rs), 0));
        }
        0x01a | 0x01b if rd == 0 => {
            let name = if code == 0x01a { "div1" } else { "divu1" };
            return Some(effect(
                format!("{name} {}, {}", gpr(rs), gpr(rt)),
                register_mask(rs) | register_mask(rt),
                0,
            ));
        }
        _ => return None,
    };
    Some(gpr_effect(n, rd, rs, rt))
}

pub(super) const CHANNELS: [&str; 16] = [
    "", "w", "z", "zw", "y", "yw", "yz", "yzw", "x", "xw", "xz", "xzw", "xy", "xyw", "xyz", "xyzw",
];
const COMPONENT: [&str; 4] = ["x", "y", "z", "w"];

pub(super) fn cop2(w: Word) -> Option<Decoded> {
    let mode = w.rs();
    if mode < 16 {
        let tail = w.0 & 0x7ff;
        if !matches!(tail, 0 | 1) {
            return None;
        }
        let (name, vector) = match mode {
            1 => ("qmfc2", true),
            2 => ("cfc2", false),
            5 => ("qmtc2", true),
            6 => ("ctc2", false),
            _ => return None,
        };
        let suffix = if tail == 1 { ".i" } else { "" };
        let cop_register = if vector { "vf" } else { "vi" };
        let rt = w.rt();
        let rd = w.rd();
        let mask = register_mask(rt);
        return Some(effect(
            format!("{name}{suffix} {}, ${cop_register}{rd}", gpr(rt)),
            if mode > 4 { mask } else { 0 },
            if mode < 4 { mask } else { 0 },
        ));
    }
    // The field named 'sa' in scalar encodings is the VU destination (fd).
    let channels = CHANNELS[usize::from(mode & 15)];
    let fs = w.rd();
    let ft = w.rt();
    let fd = w.sa();
    let function = w.function();
    let add_channels = |name: &str| {
        if channels.is_empty() {
            name.to_owned()
        } else {
            format!("{name}.{channels}")
        }
    };
    if (0x30..=0x39).contains(&function) {
        return vector_integer(w, mode);
    }
    if function >= 0x3c {
        return vector_extended(w, channels, add_channels);
    }
    let destination = format!("$vf{fd}{channels}");
    let source = format!("$vf{fs}{channels}");
    let (name, operand) = match function {
        0..=0x1b => {
            let name = ["vadd", "vsub", "vmadd", "vmsub", "vmax", "vmini", "vmul"]
                [usize::from(function / 4)];
            let broadcast = COMPONENT[usize::from(function & 3)];
            (format!("{name}{broadcast}"), format!("$vf{ft}{broadcast}"))
        }
        0x1c | 0x1d | 0x1e | 0x1f | 0x20 | 0x21 | 0x22 | 0x23 | 0x24 | 0x25 | 0x26 | 0x27
            if ft == 0 =>
        {
            let (name, scalar) = match function {
                0x1c => ("vmulq", "$Q"),
                0x1d => ("vmaxi", "$I"),
                0x1e => ("vmuli", "$I"),
                0x1f => ("vminii", "$I"),
                0x20 => ("vaddq", "$Q"),
                0x21 => ("vmaddq", "$Q"),
                0x22 => ("vaddi", "$I"),
                0x23 => ("vmaddi", "$I"),
                0x24 => ("vsubq", "$Q"),
                0x25 => ("vmsubq", "$Q"),
                0x26 => ("vsubi", "$I"),
                _ => ("vmsubi", "$I"),
            };
            (name.to_owned(), scalar.to_owned())
        }
        0x28..=0x2f => {
            let name = match function {
                0x28 => "vadd",
                0x29 => "vmadd",
                0x2a => "vmul",
                0x2b => "vmax",
                0x2c => "vsub",
                0x2d => "vmsub",
                0x2e if channels == "xyz" => "vopmsub",
                0x2f => "vmini",
                _ => return None,
            };
            (name.to_owned(), format!("$vf{ft}{channels}"))
        }
        _ => return None,
    };
    Some(effect(
        format!("{} {destination}, {source}, {operand}", add_channels(&name)),
        0,
        0,
    ))
}

fn vector_integer(w: Word, mode: u8) -> Option<Decoded> {
    if mode != 16 {
        return None;
    }
    let fs = w.rd();
    let ft = w.rt();
    let fd = w.sa();
    let text = match w.function() {
        0x30 | 0x31 | 0x34 | 0x35 if fs < 16 && ft < 16 && fd < 16 => {
            let name = match w.function() {
                0x30 => "viadd",
                0x31 => "visub",
                0x34 => "viand",
                _ => "vior",
            };
            format!("{name} $vi{fd}, $vi{fs}, $vi{ft}")
        }
        0x32 if fs < 16 && ft < 16 => {
            let immediate = (((fd << 3) as i8) >> 3) as i16;
            format!("viaddi $vi{ft}, $vi{fs}, {immediate}")
        }
        0x38 => {
            let address = ((w.0 >> 6) & 0x7fff) << 3;
            format!("vcallms {address:#x}")
        }
        0x39 if w.0 & 0xffff_07ff == 0x4a00_0039 && fs < 16 => {
            format!("vcallmsr $vi{fs}")
        }
        _ => return None,
    };
    Some(effect(text, 0, 0))
}

fn vector_extended(
    w: Word,
    channels: &str,
    add_channels: impl Fn(&str) -> String,
) -> Option<Decoded> {
    let subopcode = w.0 & 0x7ff;
    let fs = w.rd();
    let ft = w.rt();
    let both = format!("$vf{fs}{channels}, $vf{ft}{channels}");
    let conversion = [0, 4, 12, 15][usize::from(w.function() & 3)];
    let mask = w.rs() & 15;
    let fs_component = COMPONENT[usize::from(mask & 3)];
    let ft_component = COMPONENT[usize::from(mask >> 2)];
    let (name, operands) = match subopcode {
        0x03c..=0x03f | 0x07c..=0x07f | 0x0bc..=0x0bf | 0x0fc..=0x0ff | 0x1bc..=0x1bf => {
            let base = match subopcode >> 6 {
                0 => "vadda",
                1 => "vsuba",
                2 => "vmadda",
                3 => "vmsuba",
                _ => "vmula",
            };
            let component = COMPONENT[usize::from(w.function() & 3)];
            (
                add_channels(&format!("{base}{component}")),
                format!("$ACC{channels}, $vf{fs}{channels}, $vf{ft}{component}"),
            )
        }
        0x13c..=0x13f | 0x17c..=0x17f => {
            let base = if subopcode < 0x17c { "vitof" } else { "vftoi" };
            (
                add_channels(&format!("{base}{conversion}")),
                format!("$vf{ft}{channels}, $vf{fs}{channels}"),
            )
        }
        0x1fd => (
            add_channels("vabs"),
            format!("$vf{ft}{channels}, $vf{fs}{channels}"),
        ),
        0x1ff if channels == "xyz" => (
            add_channels("vclipw"),
            format!("$vf{fs}{channels}, $vf{ft}w"),
        ),
        0x1fc | 0x1fe | 0x23c..=0x23f | 0x27c..=0x27f if ft == 0 => {
            let (name, scalar) = match subopcode {
                0x1fc => ("vmulaq", "$Q"),
                0x1fe => ("vmulai", "$I"),
                0x23c => ("vaddaq", "$Q"),
                0x23d => ("vmaddaq", "$Q"),
                0x23e => ("vaddai", "$I"),
                0x23f => ("vmaddai", "$I"),
                0x27c => ("vsubaq", "$Q"),
                0x27d => ("vmsubaq", "$Q"),
                0x27e => ("vsubai", "$I"),
                _ => ("vmsubai", "$I"),
            };
            (
                add_channels(name),
                format!("$ACC{channels}, $vf{fs}{channels}, {scalar}"),
            )
        }
        0x2bc => (add_channels("vadda"), format!("$ACC{channels}, {both}")),
        0x2bd => (add_channels("vmadda"), format!("$ACC{channels}, {both}")),
        0x2be => (add_channels("vmula"), format!("$ACC{channels}, {both}")),
        0x2fc => (add_channels("vsuba"), format!("$ACC{channels}, {both}")),
        0x2fd => (add_channels("vmsuba"), format!("$ACC{channels}, {both}")),
        0x2fe if channels == "xyz" => (add_channels("vopmula"), format!("$ACC{channels}, {both}")),
        0x2ff if w.0 == 0x4a00_02ff => return Some(effect("vnop".to_owned(), 0, 0)),
        0x33c | 0x33d => {
            let name = if subopcode == 0x33c { "vmove" } else { "vmr32" };
            (
                add_channels(name),
                format!("$vf{ft}{channels}, $vf{fs}{channels}"),
            )
        }
        0x37c | 0x37e if fs < 16 => {
            let (name, address) = if subopcode == 0x37c {
                ("vlqi", format!("$vi{fs}++"))
            } else {
                ("vlqd", format!("--$vi{fs}"))
            };
            (
                add_channels(name),
                format!("$vf{ft}{channels}, ({address})"),
            )
        }
        0x37d | 0x37f if ft < 16 => {
            let (name, address) = if subopcode == 0x37d {
                ("vsqi", format!("$vi{ft}++"))
            } else {
                ("vsqd", format!("--$vi{ft}"))
            };
            (
                add_channels(name),
                format!("$vf{fs}{channels}, ({address})"),
            )
        }
        0x3bc | 0x3be => {
            let name = if subopcode == 0x3bc { "vdiv" } else { "vrsqrt" };
            (
                name.to_owned(),
                format!("$Q, $vf{fs}{fs_component}, $vf{ft}{ft_component}"),
            )
        }
        0x3bd if fs == 0 && mask & 3 == 1 => {
            ("vsqrt".to_owned(), format!("$Q, $vf{ft}{ft_component}"))
        }
        0x3fc if ft < 16 && mask < 4 => (
            "vmtir".to_owned(),
            format!("$vi{ft}, $vf{fs}{fs_component}"),
        ),
        0x3fd if fs < 16 => (add_channels("vmfir"), format!("$vf{ft}{channels}, $vi{fs}")),
        0x3fe | 0x3ff if mask.is_power_of_two() && fs < 16 && ft < 16 => {
            let name = if subopcode == 0x3fe { "vilwr" } else { "viswr" };
            (add_channels(name), format!("$vi{ft}, ($vi{fs})"))
        }
        0x43c | 0x43d if fs == 0 => {
            let name = if subopcode == 0x43c {
                "vrnext"
            } else {
                "vrget"
            };
            (add_channels(name), format!("$vf{ft}{channels}, $R"))
        }
        0x43e | 0x43f if ft == 0 && mask < 4 => {
            let name = if subopcode == 0x43e {
                "vrinit"
            } else {
                "vrxor"
            };
            (name.to_owned(), format!("$R, $vf{fs}{fs_component}"))
        }
        _ => return None,
    };
    Some(effect(format!("{name} {operands}"), 0, 0))
}
