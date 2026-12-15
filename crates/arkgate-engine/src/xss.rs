//! XSS detection, a Rust port of the libinjection XSS detector.
//!
//! Upstream project: libinjection, <https://github.com/libinjection/libinjection>.
//! Upstream license: BSD-3-Clause.
//! Ported from tag `v4.0.3`, commit `40946c5c6a0800a6d6c77d829635e66a6353a934`,
//! files `src/libinjection_xss.c` and `src/libinjection_html5.c`.
//!
//! The input is tokenized as HTML in five contexts (page text, inside a tag,
//! and inside a single, double or back quoted attribute value). A token that
//! is on one of the blacklists below marks the input as XSS. The port keeps
//! the behavior of the C code, quirks included.

pub mod html5;

use html5::{Context, TokenType, Tokenizer};

/// `attribute_t`: what kind of attribute a name is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttrKind {
    None,
    /// Always banned.
    Black,
    /// The value is a URL.
    Url,
    Style,
    /// The value holds the name of another attribute.
    Indirect,
}

/// `stripped_entities`: the only named entities that get decoded. Browsers
/// strip these characters from URLs, so `ja&Tab;vascript:` must still match.
const STRIPPED_ENTITIES: &[(&[u8], u32)] = &[(b"&Tab;", 9), (b"&NewLine;", 10)];

/// Returned by `html_decode_char_at` for an entity that is not decoded.
const AMP: u32 = b'&' as u32;

/// `gsHexDecodeMap`: value of a hex digit, or `None`.
fn hex_value(ch: u8) -> Option<u32> {
    match ch {
        b'0'..=b'9' => Some(u32::from(ch - b'0')),
        b'A'..=b'F' => Some(u32::from(ch - b'A') + 10),
        b'a'..=b'f' => Some(u32::from(ch - b'a') + 10),
        _ => None,
    }
}

/// `html_decode_char_at`. Decodes one character at the start of `src` and
/// returns it with the number of bytes consumed. Numeric entities are decoded
/// with or without the closing `;`. Returns `None` for empty input.
fn html_decode_char_at(src: &[u8]) -> Option<(u32, usize)> {
    let first = *src.first()?;
    let len = src.len();
    let third = src.get(2).copied();
    let is_hex = third == Some(b'x') || third == Some(b'X');
    if first != b'&' || len < 3 || (is_hex && len < 4) {
        return Some((u32::from(first), 1));
    }

    if src.get(1) != Some(&b'#') {
        // Named entities are not decoded, except the stripped ones.
        for &(name, value) in STRIPPED_ENTITIES {
            if src.starts_with(name) {
                return Some((value, name.len()));
            }
        }
        return Some((AMP, 1));
    }

    let (base, start) = if is_hex { (16, 3) } else { (10, 2) };
    let digit = |index: usize| -> Option<u32> {
        let ch = src.get(index).copied()?;
        if is_hex {
            hex_value(ch)
        } else {
            ch.is_ascii_digit().then(|| u32::from(ch - b'0'))
        }
    };

    // Degenerate case "&#?".
    let Some(mut val) = digit(start) else {
        return Some((AMP, 1));
    };
    let mut i = start + 1;
    while let Some(&ch) = src.get(i) {
        if ch == b';' {
            return Some((val, i + 1));
        }
        let Some(d) = digit(i) else {
            return Some((val, i));
        };
        // Cannot overflow: val is at most 0x1000FF here.
        val = val * base + d;
        if val > 0x0010_00FF {
            return Some((AMP, 1));
        }
        i += 1;
    }
    Some((val, i))
}

/// `BLACKATTREVENT`: event handler names without the `on` prefix. All of
/// them are banned. Order is the same as upstream.
const BLACK_ATTR_EVENTS: &[&[u8]] = &[
    b"ABORT",
    b"ACCESSKEYNOTFOUND",
    b"ACTIVATE",
    b"ACTIVE",
    b"ADDSOURCEBUFFER",
    b"ADDSTREAM",
    b"ADDTRACK",
    b"AFTERPAINT",
    b"AFTERPRINT",
    b"AFTERSCRIPTEXECUTE",
    b"ANIMATIONCANCEL",
    b"ANIMATIONEND",
    b"ANIMATIONITERATION",
    b"ANIMATIONSTART",
    b"AUDIOEND",
    b"AUDIOCOMPLETE",
    b"AUDIOPROCESS",
    b"AUDIOSTART",
    b"AUTOCOMPLETE",
    b"AUTOCOMPLETEERROR",
    b"AUXCLICK",
    b"BACKGROUNDFETCHABORT",
    b"BACKGROUNDFETCHCLICK",
    b"BACKGROUNDFETCHFAIL",
    b"BACKGROUNDFETCHSUCCESS",
    b"BEFOREACTIVATE",
    b"BEFORECOPY",
    b"BEFORECUT",
    b"BEFOREINPUT",
    b"BEFORELOAD",
    b"BEFOREMATCH",
    b"BEFOREPASTE",
    b"BEFOREPRINT",
    b"BEFORESCRIPTEXECUTE",
    b"BEFORETOGGLE",
    b"BEFOREUNLOAD",
    b"BEGINEVENT",
    b"BLOCKED",
    b"BLUR",
    b"BOUNDARY",
    b"BUFFEREDAMOUNTLOW",
    b"BUFFEREDCHANGE",
    b"CACHED",
    b"CANCEL",
    b"CANPLAY",
    b"CANPLAYTHROUGH",
    b"CHANGE",
    b"CHARGINGCHANGE",
    b"CHARGINGTIMECHANGE",
    b"CHECKING",
    b"CLICK",
    b"CLOSE",
    b"CLOSING",
    b"COMPLETE",
    b"COMPOSITIONEND",
    b"COMPOSITIONSTART",
    b"COMPOSITIONCHANGE",
    b"COMPOSITIONUPDATE",
    b"COMMAND",
    b"CONFIGURATIONCHANGE",
    b"CONNECT",
    b"CONNECTING",
    b"CONNECTIONSTATECHANGE",
    b"CONTENTVISIBILITYAUTOSTATECHANGE",
    b"CONTEXTLOST",
    b"CONTEXTMENU",
    b"CONTEXTRESTORED",
    b"CONTROLLERCHANGE",
    b"COOKIECHANGE",
    b"COORDINATORSTATECHANGE",
    b"COPY",
    b"COUPONCODECHANGED",
    b"CUECHANGE",
    b"CURRENTENTRYCHANGE",
    b"CUT",
    b"DATAAVAILABLE",
    b"DATACHANNEL",
    b"DBLCLICK",
    b"DEQUEUE",
    b"DEVICECHANGE",
    b"DEVICELIGHT",
    b"DEVICEMOTION",
    b"DEVICEORIENTATION",
    b"DEVICEORIENTATIONABSOLUTE",
    b"DISCHARGINGTIMECHANGE",
    b"DISCONNECT",
    b"DISPOSE",
    b"DOMACTIVATE",
    b"DOMCHARACTERDATAMODIFIED",
    b"DOMCONTENTLOADED",
    b"DOMNODEINSERTED",
    b"DOMNODEINSERTEDINTODOCUMENT",
    b"DOMNODEREMOVED",
    b"DOMNODEREMOVEDFROMDOCUMENT",
    b"DOMSUBTREEMODIFIED",
    b"DOWNLOADING",
    b"DRAG",
    b"DRAGEND",
    b"DRAGENTER",
    b"DRAGLEAVE",
    b"DRAGEXIT",
    b"DRAGOVER",
    b"DRAGSTART",
    b"DROP",
    b"DURATIONCHANGE",
    b"EMPTIED",
    b"ENCRYPTED",
    b"EDGEUICANCELED",
    b"EDGEUICOMPLETED",
    b"EDGEUISTARTED",
    b"EDITORBEFOREINPUT",
    b"EDITORINPUT",
    b"END",
    b"ENDED",
    b"ENDEVENT",
    b"ENDSTREAMING",
    b"ENTER",
    b"ENTERPICTUREINPICTURE",
    b"ERROR",
    b"EXIT",
    b"FENCEDTREECLICK",
    b"FETCH",
    b"FINISH",
    b"FOCUS",
    b"FOCUSIN",
    b"FOCUSOUT",
    b"FORMCHANGE",
    b"FORMCHECKBOXSTATECHANGE",
    b"FORMDATA",
    b"FORMINVALID",
    b"FORMRADIOSTATECHANGE",
    b"FORMRESET",
    b"FORMSELECT",
    b"FORMSUBMIT",
    b"FULLSCREENCHANGE",
    b"FULLSCREENERROR",
    b"GAMEPADAXISMOVE",
    b"GAMEPADBUTTONDOWN",
    b"GAMEPADBUTTONUP",
    b"GAMEPADCONNECTED",
    b"GAMEPADDISCONNECTED",
    b"GATHERINGSTATECHANGE",
    b"GESTURECHANGE",
    b"GESTUREEND",
    b"GESTURESCROLLEND",
    b"GESTURESCROLLSTART",
    b"GESTURESCROLLUPDATE",
    b"GESTURESTART",
    b"GESTURETAP",
    b"GESTURETAPDOWN",
    b"GOTPOINTERCAPTURE",
    b"HASHCHANGE",
    b"ICECANDIDATE",
    b"ICECANDIDATEERROR",
    b"ICECONNECTIONSTATECHANGE",
    b"ICEGATHERINGSTATECHANGE",
    b"IMAGEABORT",
    b"INACTIVE",
    b"INPUT",
    b"INPUTSOURCESCHANGE",
    b"INSTALL",
    b"INVALID",
    b"INVOKE",
    b"KEYDOWN",
    b"KEYPRESS",
    b"KEYSTATUSESCHANGE",
    b"KEYUP",
    b"LANGUAGECHANGE",
    b"LEAVEPICTUREINPICTURE",
    b"LEGACYATTRMODIFIED",
    b"LEGACYCHARACTERDATAMODIFIED",
    b"LEGACYDOMACTIVATE",
    b"LEGACYDOMFOCUSIN",
    b"LEGACYDOMFOCUSOUT",
    b"LEGACYMOUSELINEORPAGESCROLL",
    b"LEGACYMOUSEPIXELSCROLL",
    b"LEGACYNODEINSERTED",
    b"LEGACYNODEINSERTEDINTODOCUMENT",
    b"LEGACYNODEREMOVED",
    b"LEGACYNODEREMOVEDFROMDOCUMENT",
    b"LEGACYSUBTREEMODIFIED",
    b"LEGACYTEXTINPUT",
    b"LEVELCHANGE",
    b"LOAD",
    b"LOADEDDATA",
    b"LOADEDMETADATA",
    b"LOADEND",
    b"LOADING",
    b"LOADINGDONE",
    b"LOADINGERROR",
    b"LOADSTART",
    b"LOSTPOINTERCAPTURE",
    b"MAGNIFYGESTURE",
    b"MAGNIFYGESTURESTART",
    b"MAGNIFYGESTUREUPDATE",
    b"MARK",
    b"MEDIARECORDERDATAAVAILABLE",
    b"MEDIARECORDERSTOP",
    b"MEDIARECORDERWARNING",
    b"MERCHANTVALIDATION",
    b"MESSAGE",
    b"MESSAGEERROR",
    b"MOUSEDOUBLECLICK",
    b"MOUSEDOWN",
    b"MOUSEENTER",
    b"MOUSEEXPLOREBYTOUCH",
    b"MOUSEHITTEST",
    b"MOUSELEAVE",
    b"MOUSELONGTAP",
    b"MOUSEMOVE",
    b"MOUSEOUT",
    b"MOUSEOVER",
    b"MOUSEUP",
    b"MOUSEWHEEL",
    b"MOZFULLSCREENCHANGE",
    b"MOZFULLSCREENERROR",
    b"MOZPOINTERLOCKCHANGE",
    b"MOZPOINTERLOCKERROR",
    b"MOZVISUALRESIZE",
    b"MOZVISUALSCROLL",
    b"MUTE",
    b"NAVIGATE",
    b"NAVIGATEERROR",
    b"NAVIGATESUCCESS",
    b"NEGOTIATIONNEEDED",
    b"NEXTTRACK",
    b"NOMATCH",
    b"NOTIFICATIONCLICK",
    b"NOTIFICATIONCLOSE",
    b"NOUPDATE",
    b"OBSOLETE",
    b"OFFLINE",
    b"ONLINE",
    b"OPEN",
    b"ORIENTATIONCHANGE",
    b"OVERFLOWCHANGED",
    b"OVERSCROLL",
    b"PAGEHIDE",
    b"PAGEREVEAL",
    b"PAGESHOW",
    b"PAGESWAP",
    b"PASTE",
    b"PAUSE",
    b"PAYERDETAILCHANGE",
    b"PAYMENTAUTHORIZED",
    b"PAYMENTMETHODCHANGE",
    b"PAYMENTMETHODSELECTED",
    b"PLAY",
    b"PLAYING",
    b"POINTERAUXCLICK",
    b"POINTERCANCEL",
    b"POINTERCLICK",
    b"POINTERDOWN",
    b"POINTERENTER",
    b"POINTERGOTCAPTURE",
    b"POINTERLEAVE",
    b"POINTERLOCKCHANGE",
    b"POINTERLOCKERROR",
    b"POINTERLOSTCAPTURE",
    b"POINTERMOVE",
    b"POINTEROUT",
    b"POINTEROVER",
    b"POINTERRAWUPDATE",
    b"POINTERUP",
    b"POPSTATE",
    b"PRESSTAPGESTURE",
    b"PREVIOUSTRACK",
    b"PROPERTYCHANGE",
    b"PROCESSORERROR",
    b"PROGRESS",
    b"PUSH",
    b"PUSHNOTIFICATION",
    b"PUSHSUBSCRIPTIONCHANGE",
    b"QUALITYCHANGE",
    b"RATECHANGE",
    b"READYSTATECHANGE",
    b"REDRAW",
    b"REJECTIONHANDLED",
    b"RELEASE",
    b"REMOVE",
    b"REMOVESOURCEBUFFER",
    b"REMOVESTREAM",
    b"REMOVETRACK",
    b"REPEAT",
    b"REPEATEVENT",
    b"RESET",
    b"RESIZE",
    b"RESOURCETIMINGBUFFERFULL",
    b"RESULT",
    b"RESUME",
    b"ROTATEGESTURE",
    b"ROTATEGESTURESTART",
    b"ROTATEGESTUREUPDATE",
    b"RTCTRANSFORM",
    b"SCROLL",
    b"SCROLLEDAREACHANGED",
    b"SCROLLEND",
    b"SCROLLPORTOVERFLOW",
    b"SCROLLPORTUNDERFLOW",
    b"SCROLLSNAPCHANGE",
    b"SCROLLSNAPCHANGING",
    b"SEARCH",
    b"SECURITYPOLICYVIOLATION",
    b"SEEKED",
    b"SEEKING",
    b"SELECT",
    b"SELECTEDCANDIDATEPAIRCHANGE",
    b"SELECTEND",
    b"SELECTIONCHANGE",
    b"SELECTSTART",
    b"SHIPPINGADDRESSCHANGE",
    b"SHIPPINGCONTACTSELECTED",
    b"SHIPPINGMETHODSELECTED",
    b"SHIPPINGOPTIONCHANGE",
    b"SHOW",
    b"SIGNALINGSTATECHANGE",
    b"SLOTCHANGE",
    b"SMILBEGINEVENT",
    b"SMILENDEVENT",
    b"SMILREPEATEVENT",
    b"SORT",
    b"SOUNDEND",
    b"SOUNDSTART",
    b"SOURCECLOSE",
    b"SOURCEENDED",
    b"SOURCEOPEN",
    b"SPEECHEND",
    b"SPEECHSTART",
    b"SQUEEZE",
    b"SQUEEZEEND",
    b"SQUEEZESTART",
    b"STALLED",
    b"START",
    b"STARTED",
    b"STARTSTREAMING",
    b"STATECHANGE",
    b"STOP",
    b"STORAGE",
    b"SUBMIT",
    b"SVGLOAD",
    b"SVGSCROLL",
    b"SWIPEGESTURE",
    b"SWIPEGESTUREEND",
    b"SWIPEGESTUREMAYSTART",
    b"SWIPEGESTURESTART",
    b"SWIPEGESTUREUPDATE",
    b"SUCCESS",
    b"SUSPEND",
    b"TAPGESTURE",
    b"TEXTINPUT",
    b"TIMEOUT",
    b"TIMEUPDATE",
    b"TOGGLE",
    b"TONECHANGE",
    b"TOUCHCANCEL",
    b"TOUCHEND",
    b"TOUCHFORCECHANGE",
    b"TOUCHMOVE",
    b"TOUCHSTART",
    b"TRACK",
    b"TRANSITIONCANCEL",
    b"TRANSITIONEND",
    b"TRANSITIONRUN",
    b"TRANSITIONSTART",
    b"UNCAPTUREDERROR",
    b"UNHANDLEDREJECTION",
    b"UNIDENTIFIEDEVENT",
    b"UNLOAD",
    b"UNMUTE",
    b"USERPROXIMITY",
    b"UPDATE",
    b"UPDATEEND",
    b"UPDATEFOUND",
    b"UPDATEREADY",
    b"UPDATESTART",
    b"UPGRADENEEDED",
    b"VALIDATEMERCHANT",
    b"VERSIONCHANGE",
    b"VISIBILITYCHANGE",
    b"VOICESCHANGED",
    b"VOLUMECHANGE",
    b"VRDISPLAYACTIVATE",
    b"VRDISPLAYCONNECT",
    b"VRDISPLAYDEACTIVATE",
    b"VRDISPLAYDISCONNECT",
    b"VRDISPLAYPRESENTCHANGE",
    b"WAITING",
    b"WAITINGFORKEY",
    b"WEBGLCONTEXTCREATIONERROR",
    b"WEBGLCONTEXTLOST",
    b"WEBGLCONTEXTRESTORED",
    b"WEBKITANIMATIONEND",
    b"WEBKITANIMATIONITERATION",
    b"WEBKITANIMATIONSTART",
    b"WEBKITASSOCIATEFORMCONTROLS",
    b"WEBKITAUTOFILLREQUEST",
    b"WEBKITBEFORETEXTINSERTED",
    b"WEBKITBEGINFULLSCREEN",
    b"WEBKITCURRENTPLAYBACKTARGETISWIRELESSCHANGED",
    b"WEBKITENDFULLSCREEN",
    b"WEBKITFULLSCREENCHANGE",
    b"WEBKITFULLSCREENERROR",
    b"WEBKITKEYADDED",
    b"WEBKITKEYERROR",
    b"WEBKITKEYMESSAGE",
    b"WEBKITMEDIASESSIONMETADATACHANGED",
    b"WEBKITMOUSEFORCECHANGED",
    b"WEBKITMOUSEFORCEDOWN",
    b"WEBKITMOUSEFORCEUP",
    b"WEBKITMOUSEFORCEWILLBEGIN",
    b"WEBKITNEEDKEY",
    b"WEBKITNETWORKINFOCHANGE",
    b"WEBKITPLAYBACKTARGETAVAILABILITYCHANGED",
    b"WEBKITPRESENTATIONMODECHANGED",
    b"WEBKITREMOVESOURCEBUFFER",
    b"WEBKITSHADOWROOTATTACHED",
    b"WEBKITSOURCECLOSE",
    b"WEBKITSOURCEENDED",
    b"WEBKITSOURCEOPEN",
    b"WEBKITTRANSITIONEND",
    b"WHEEL",
    b"WRITE",
    b"WRITEEND",
    b"WRITESTART",
    b"XULBROADCAST",
    b"XULCOMMANDUPDATE",
    b"XULPOPUPHIDDEN",
    b"XULPOPUPHIDING",
    b"XULPOPUPSHOWING",
    b"XULPOPUPSHOWN",
    b"XULSYSTEMSTATUSBARCLICK",
    b"ZOOM",
];

/// `BLACKATTR`: attribute names with a meaning for the detector.
const BLACK_ATTRS: &[(&[u8], AttrKind)] = &[
    (b"ACTION", AttrKind::Url),             // form
    (b"ATTRIBUTENAME", AttrKind::Indirect), // SVG
    (b"BY", AttrKind::Url),                 // SVG
    (b"BACKGROUND", AttrKind::Url),         // IE6, O11
    (b"DATAFORMATAS", AttrKind::Black),     // IE
    (b"DATASRC", AttrKind::Black),          // IE
    (b"DYNSRC", AttrKind::Url),             // obsolete img attribute
    (b"FILTER", AttrKind::Style),           // Opera, SVG inline style
    (b"FORMACTION", AttrKind::Url),         // HTML 5
    (b"FOLDER", AttrKind::Url),             // only on A tags, IE only
    (b"FROM", AttrKind::Url),               // SVG
    (b"HANDLER", AttrKind::Url),            // SVG Tiny, Opera
    (b"HREF", AttrKind::Url),
    (b"LOWSRC", AttrKind::Url), // obsolete img attribute
    (b"POSTER", AttrKind::Url), // Opera 10, 11
    (b"SRC", AttrKind::Url),
    (b"STYLE", AttrKind::Style),
    (b"TO", AttrKind::Url),     // SVG
    (b"VALUES", AttrKind::Url), // SVG
    (b"XLINK:HREF", AttrKind::Url),
];

/// `BLACKTAG`: tag names that are always banned.
const BLACK_TAGS: &[&[u8]] = &[
    b"APPLET",
    b"BASE",
    b"COMMENT", // IE http://html5sec.org/#38
    b"EMBED",
    b"FRAME",
    b"FRAMESET",
    b"HANDLER", // Opera SVG, effectively a script tag
    b"IFRAME",
    b"IMPORT",
    b"ISINDEX",
    b"LINK",
    b"LISTENER",
    b"META",
    b"NOSCRIPT",
    b"OBJECT",
    b"SCRIPT",
    b"STYLE",
    b"VMLFRAME",
    b"XML",
    b"XSS",
];

/// `cstrcasecmp_with_null(a, b, n) == 0`. True when `b`, with NUL bytes
/// dropped and ASCII lower case folded to upper, is exactly `a`. `a` must be
/// upper case.
fn eq_ignore_case_and_nul(a: &[u8], b: &[u8]) -> bool {
    let mut ai = 0;
    for &raw in b {
        if raw == 0 {
            continue;
        }
        // Past the end of `a` the C code reads its NUL terminator, which
        // never equals a byte of `b` that is not NUL.
        if a.get(ai) != Some(&raw.to_ascii_uppercase()) {
            return false;
        }
        ai += 1;
    }
    ai == a.len()
}

/// `htmlencode_startswith`. Does the HTML encoded string `b` start with the
/// upper case prefix `a`? Case is ignored. Leading whitespace and control
/// characters are ignored, and so are NUL, TAB, LF and CR anywhere, because
/// browsers strip them from URLs.
fn htmlencode_startswith(a: &[u8], b: &[u8]) -> bool {
    let mut ai = 0;
    let mut rest = b;
    let mut first = true;
    while !rest.is_empty() {
        if ai >= a.len() {
            return true;
        }
        let Some((cb, consumed)) = html_decode_char_at(rest) else {
            break;
        };
        rest = rest.get(consumed..).unwrap_or(&[]);

        if first && cb <= 32 {
            continue;
        }
        first = false;

        if cb == 0 || cb == 9 || cb == 10 || cb == 13 {
            continue;
        }

        // A reference above 0xFF is no ASCII letter.
        let Ok(byte) = u8::try_from(cb) else {
            return false;
        };
        if a.get(ai) != Some(&byte.to_ascii_uppercase()) {
            return false;
        }
        ai += 1;
    }
    ai >= a.len()
}

/// `is_black_tag`.
fn is_black_tag(s: &[u8]) -> bool {
    let Some(head) = s.first_chunk::<3>() else {
        return false;
    };

    if BLACK_TAGS.iter().any(|tag| eq_ignore_case_and_nul(tag, s)) {
        return true;
    }

    // Anything SVG or XSL(T) related.
    head.eq_ignore_ascii_case(b"SVG") || head.eq_ignore_ascii_case(b"XSL")
}

/// Every input that the detector reports contains at least one of these
/// bytes. A tag, a comment and a doctype start with `<`. An attribute is
/// only judged by its value, and a value follows `=`.
pub const REQUIRED: [u8; 2] = *b"<=";

/// How event handler and namespace attribute names are compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Names {
    /// As the upstream C code: a name that starts with a listed event
    /// handler, with `xmlns` or with `xlink` is dangerous.
    Prefix,
    /// As the Go port used by Coraza: only the exact names are dangerous.
    Exact,
}

/// The exact name comparison of the Go port: NUL bytes are dropped and
/// ASCII case is ignored.
fn is_black_attr_exact(s: &[u8]) -> Option<AttrKind> {
    let name: Vec<u8> = s
        .iter()
        .filter(|&&b| b != 0)
        .map(u8::to_ascii_uppercase)
        .collect();
    if name.len() < 5 {
        return None;
    }
    let event = name.strip_prefix(b"ON");
    let listed = event.is_some_and(|rest| BLACK_ATTR_EVENTS.contains(&rest));
    (listed || name == b"XMLNS" || name == b"XLINK").then_some(AttrKind::Black)
}

/// `is_black_attr`.
fn is_black_attr(s: &[u8], names: Names) -> AttrKind {
    if s.len() < 2 {
        return AttrKind::None;
    }
    if names == Names::Exact {
        return is_black_attr_exact(s).unwrap_or_else(|| {
            BLACK_ATTRS
                .iter()
                .find(|(name, _)| eq_ignore_case_and_nul(name, s))
                .map_or(AttrKind::None, |&(_, kind)| kind)
        });
    }

    if s.len() >= 5 {
        // JavaScript on.* event handlers.
        if let Some((on, rest)) = s.split_first_chunk::<2>()
            && on.eq_ignore_ascii_case(b"ON")
        {
            for name in BLACK_ATTR_EVENTS {
                // Compare at most the length of the event name, so a longer
                // attribute name still matches by prefix.
                let max_len = rest.len().min(name.len());
                let head = rest.get(..max_len).unwrap_or(rest);
                if eq_ignore_case_and_nul(name, head) {
                    return AttrKind::Black;
                }
            }
        }

        // XMLNS can be used to create arbitrary tags.
        let head = s.get(..5).unwrap_or(s);
        if eq_ignore_case_and_nul(b"XMLNS", head) || eq_ignore_case_and_nul(b"XLINK", head) {
            return AttrKind::Black;
        }
    }

    BLACK_ATTRS
        .iter()
        .find(|(name, _)| eq_ignore_case_and_nul(name, s))
        .map_or(AttrKind::None, |&(_, kind)| kind)
}

/// `is_black_url`.
fn is_black_url(s: &[u8]) -> bool {
    // "JAVA" covers JAVA and JAVASCRIPT. VBSCRIPT is obsolete but still a
    // useful signal.
    const SCHEMES: [&[u8]; 4] = [b"DATA", b"VIEW-SOURCE", b"JAVA", b"VBSCRIPT"];

    // Skip whitespace, control characters and all bytes from 127 up. High
    // bytes are skipped on purpose: they are not ASCII, and some browsers
    // treat UTF-8 whitespace or stray high bytes as nothing.
    let start = s.iter().position(|&b| b > 32 && b < 127).unwrap_or(s.len());
    let s = s.get(start..).unwrap_or(&[]);

    SCHEMES
        .iter()
        .any(|scheme| htmlencode_startswith(scheme, s))
}

/// The comment checks of `libinjection_is_xss`.
fn is_black_comment(token: &[u8]) -> bool {
    // IE uses a "`" as a tag ending char.
    if token.contains(&b'`') {
        return true;
    }

    // IE conditional comment, or an XML declaration.
    if token.len() > 3
        && let Some(&[c0, c1, c2]) = token.first_chunk::<3>()
    {
        if c0 == b'[' && c1.eq_ignore_ascii_case(&b'i') && c2.eq_ignore_ascii_case(&b'f') {
            return true;
        }
        if [c0, c1, c2].eq_ignore_ascii_case(b"XML") {
            return true;
        }
    }

    // IE <?import pseudo tag, or an XML entity definition.
    if token.len() > 5
        && let Some(head) = token.get(..6)
        && (eq_ignore_case_and_nul(b"IMPORT", head) || eq_ignore_case_and_nul(b"ENTITY", head))
    {
        return true;
    }

    false
}

/// `libinjection_is_xss`: checks the input in one parsing context.
pub fn is_xss_in_context(input: &[u8], context: Context) -> bool {
    is_xss_in_context_with(input, context, Names::Prefix)
}

/// Like [`is_xss_in_context`], with a choice of name comparison.
pub fn is_xss_in_context_with(input: &[u8], context: Context, names: Names) -> bool {
    let mut h5 = Tokenizer::new(input, context);
    let mut attr = AttrKind::None;
    while h5.next_token() {
        let token_type = h5.token_type();
        let token = h5.token();
        if token_type != TokenType::AttrValue {
            attr = AttrKind::None;
        }

        let found = match token_type {
            TokenType::Doctype => true,
            TokenType::TagNameOpen => is_black_tag(token),
            TokenType::AttrName => {
                attr = is_black_attr(token, names);
                false
            }
            TokenType::AttrValue => {
                let kind = attr;
                attr = AttrKind::None;
                match kind {
                    AttrKind::None => false,
                    AttrKind::Black | AttrKind::Style => true,
                    AttrKind::Url => is_black_url(token),
                    // An attribute name is given in a value.
                    AttrKind::Indirect => is_black_attr(token, names) != AttrKind::None,
                }
            }
            TokenType::TagComment => is_black_comment(token),
            _ => false,
        };
        if found {
            return true;
        }
    }
    false
}

/// `libinjection_xss`: true when the input is XSS in any of the five
/// parsing contexts. Never panics, whatever the bytes are.
pub fn is_xss(input: &[u8]) -> bool {
    Context::ALL
        .iter()
        .any(|&context| is_xss_in_context(input, context))
}

/// Like [`is_xss`], with a choice of name comparison.
pub fn is_xss_with(input: &[u8], names: Names) -> bool {
    Context::ALL
        .iter()
        .any(|&context| is_xss_in_context_with(input, context, names))
}
