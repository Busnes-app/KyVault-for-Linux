#!/usr/bin/env python3
"""A throwaway Secret Service for scripts/test-keyring.sh. Memory only, one collection, no prompts."""
import base64
import os

from gi.repository import Gio, GLib

if os.environ.get("KY_PRIVATE_BUS") != "1":
    raise SystemExit("only for the private bus of scripts/test-keyring.sh")
S, ROOT = "org.freedesktop.Secret.", "/org/freedesktop/secrets"
COLL = ROOT + "/collection/test"
XML = f"""<node>
<interface name="{S}Service">
 <method name="OpenSession"><arg type="s" direction="in"/><arg type="v" direction="in"/><arg type="v" direction="out"/><arg type="o" direction="out"/></method>
 <method name="SearchItems"><arg type="a{{ss}}" direction="in"/><arg type="ao" direction="out"/><arg type="ao" direction="out"/></method>
 <method name="Unlock"><arg type="ao" direction="in"/><arg type="ao" direction="out"/><arg type="o" direction="out"/></method>
 <method name="GetSecrets"><arg type="ao" direction="in"/><arg type="o" direction="in"/><arg type="a{{o(oayays)}}" direction="out"/></method>
 <method name="ReadAlias"><arg type="s" direction="in"/><arg type="o" direction="out"/></method>
 <property name="Collections" type="ao" access="read"/>
</interface>
<interface name="{S}Collection">
 <method name="CreateItem"><arg type="a{{sv}}" direction="in"/><arg type="(oayays)" direction="in"/><arg type="b" direction="in"/><arg type="o" direction="out"/><arg type="o" direction="out"/></method>
 <property name="Locked" type="b" access="read"/><property name="Items" type="ao" access="read"/>
</interface>
<interface name="{S}Item">
 <method name="Delete"><arg type="o" direction="out"/></method>
 <property name="Locked" type="b" access="read"/><property name="Attributes" type="a{{ss}}" access="read"/><property name="Label" type="s" access="read"/>
</interface></node>"""
info = {i.name: i for i in Gio.DBusNodeInfo.new_for_xml(XML).interfaces}
items, count = {}, 0  # path -> [attributes, secret bytes, content type, registration]


def call(bus, _sender, path, _iface, method, args, inv, again=False):
    global count
    a = args.unpack()
    asked = a[0] if method == "SearchItems" else a[0][S + "Item.Attributes"] if method == "CreateItem" else None
    if asked:  # two-apps.py looks here for who asked for whose entry
        print(method, asked.get("server"), flush=True)
    if method == "OpenSession":
        if a[0] != "plain":
            inv.return_dbus_error("org.freedesktop.DBus.Error.NotSupported", "plain only")
            return
        out = GLib.Variant("(vo)", (GLib.Variant("s", ""), ROOT + "/session/1"))
    elif method == "SearchItems":
        out = GLib.Variant("(aoao)", ([p for p, i in items.items() if a[0].items() <= i[0].items()], []))
    elif method == "Unlock":
        out = GLib.Variant("(aoo)", (a[0], "/"))
    elif method == "GetSecrets":
        out = GLib.Variant("(a{o(oayays)})", ({p: (a[1], b"", items[p][1], items[p][2]) for p in a[0] if p in items},))
    elif method == "ReadAlias":
        out = GLib.Variant("(o)", (COLL,))
    elif method == "CreateItem":
        text = base64.b64decode(bytes(a[1][2]))  # QtKeychain's way to store bytes; it ignores what is not base64
        if b"never" in text:
            return
        if b"late" in text and not again:
            GLib.timeout_add(3000, lambda: call(bus, _sender, path, _iface, method, args, inv, True))
            return
        attributes = a[0][S + "Item.Attributes"]
        item = next((p for p, i in items.items() if i[0] == attributes), None)
        if not item:
            count += 1
            item = f"{COLL}/{count}"
            items[item] = [attributes, b"", "", bus.register_object(item, info[S + "Item"], call, get, None)]
        items[item][1:3] = bytes(a[1][2]), a[1][3]
        out = GLib.Variant("(oo)", (item, "/"))
    elif method == "Delete":
        bus.unregister_object(items.pop(path)[3])
        out = GLib.Variant("(o)", ("/",))
    inv.return_value(out)


def get(_bus, _sender, path, _iface, prop):
    return {"Locked": lambda: GLib.Variant("b", False), "Label": lambda: GLib.Variant("s", "test"),
            "Collections": lambda: GLib.Variant("ao", [COLL]), "Items": lambda: GLib.Variant("ao", list(items)),
            "Attributes": lambda: GLib.Variant("a{ss}", items[path][0])}[prop]()


def ready(bus, _name):
    bus.register_object(ROOT, info[S + "Service"], call, get, None)
    for p in (COLL, ROOT + "/aliases/default"):
        bus.register_object(p, info[S + "Collection"], call, get, None)


Gio.bus_own_name(Gio.BusType.SESSION, "org.freedesktop.secrets", 0, ready, lambda *_: print("ready", flush=True), lambda *_: os._exit(1))
GLib.MainLoop().run()
