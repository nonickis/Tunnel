"""Profile Manager tab for the Windows desktop GUI.

All persistence and isolation live in :class:`cfpicker.profile_library.ProfileLibrary`;
this module only renders summaries and asks the host window to switch.  A
switch is refused while a scan or source operation is still running, so a
worker started in profile A can never write into profile B.
"""

from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Any

from cfpicker.profile_library import ProfileLibrary, ProfileLibraryError
from cfpicker.profiles import default_store

COLUMNS = (
    ("name", "Название", 210),
    ("active", "Active", 65),
    ("created", "Создан", 135),
    ("updated", "Изменён", 135),
    ("sources", "Источники", 75),
    ("mode", "Режим", 70),
    ("network", "Сеть", 80),
    ("state", "Состояние", 220),
)


class ProfilesPanel(ttk.Frame):
    def __init__(self, master: Any, host: Any) -> None:
        super().__init__(master, padding=8)
        self.host = host
        self.library: ProfileLibrary = host.library
        self.selected_id = ""
        self.summaries: list[dict[str, Any]] = []
        self._build()
        self.refresh()

    # ------------------------------------------------------------------- layout
    def _build(self) -> None:
        intro = ttk.Label(
            self,
            text=(
                "Профили изолируют настройки, источники, поколения и историю. "
                "Легаси-профиль profile.json не изменяется без явной миграции."
            ),
            wraplength=900,
            foreground="#555",
        )
        intro.pack(anchor="w", pady=(0, 6))

        table = ttk.Frame(self)
        table.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(
            table,
            columns=[column[0] for column in COLUMNS],
            show="headings",
            height=9,
            selectmode="browse",
        )
        for key, label, width in COLUMNS:
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, anchor="w", stretch=key == "state")
        scroll = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        hscroll = ttk.Scrollbar(table, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.configure(xscrollcommand=hscroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        hscroll.pack(side="bottom", fill="x")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", lambda *_: self.show_details())

        buttons = ttk.Frame(self)
        buttons.pack(fill="x", pady=(6, 0))
        for index, (label, command) in enumerate((
            ("Создать", self.create_dialog),
            ("Копировать", self.duplicate_selected),
            ("Переименовать", self.rename_selected),
            ("Переключить", self.switch_selected),
            ("Экспорт", self.export_selected),
            ("Импорт", self.import_dialog),
            ("Удалить", self.delete_selected),
            ("Восстановить", self.restore_dialog),
            ("Детали", self.show_details),
            ("Миграция схемы", self.migrate_selected),
            ("Мигрировать legacy", self.migrate_legacy),
            ("Сбросить active", self.clear_active),
            ("Обновить", self.refresh),
        )):
            ttk.Button(buttons, text=label, command=command).grid(
                row=index // 6, column=index % 6, sticky="ew", padx=(0, 4), pady=2
            )
        for column in range(6):
            buttons.columnconfigure(column, weight=1)

        self.legacy_var = tk.StringVar()
        ttk.Label(self, textvariable=self.legacy_var, foreground="#555").pack(
            anchor="w", pady=(6, 0)
        )
        self.status = tk.StringVar(value="Готово")
        ttk.Label(self, textvariable=self.status).pack(anchor="w", pady=(4, 0))

    def _on_select(self, _event: Any = None) -> None:
        selection = self.tree.selection()
        self.selected_id = str(selection[0]) if selection else ""

    # -------------------------------------------------------------------- table
    def refresh(self) -> None:
        try:
            self.summaries = self.library.list()
        except ProfileLibraryError as exc:
            self.status.set(f"Профили недоступны: {exc}")
            self.summaries = []
        self.tree.delete(*self.tree.get_children())
        for item in self.summaries:
            state = item.get("error") or (
                "OK" if item.get("configured") else "глобальные источники"
            )
            self.tree.insert(
                "",
                "end",
                iid=item["id"],
                values=(
                    item.get("name", ""),
                    "●" if item.get("active") else "",
                    str(item.get("created_at") or "")[:19].replace("T", " "),
                    str(item.get("updated_at") or "")[:19].replace("T", " "),
                    item.get("sources_count", 0),
                    item.get("mode") or "—",
                    "Offline" if item.get("offline") else "Online",
                    state,
                ),
                tags=("error",) if item.get("error") else (),
            )
        self.tree.tag_configure("error", foreground="#b00020")
        if self.selected_id and self.tree.exists(self.selected_id):
            self.tree.selection_set(self.selected_id)
        elif self.summaries:
            self.selected_id = self.summaries[0]["id"]
            self.tree.selection_set(self.selected_id)
        else:
            self.selected_id = ""
        active = next((item for item in self.summaries if item.get("active")), None)
        if active:
            self.legacy_var.set(f"Активный профиль: {active['name']}")
        elif getattr(self.host, "_using_library", False):
            self.legacy_var.set("Активный профиль не выбран")
        else:
            self.legacy_var.set(
                "Сейчас используется легаси-профиль profile.json. "
                "Создайте профиль или нажмите «Мигрировать legacy»."
            )

    # -------------------------------------------------------------------- CRUD
    def create_profile(
        self, name: str, *, base_id: str | None = None, activate: bool = False
    ) -> str:
        source = None
        if base_id:
            source = self.library.load(base_id)
        created = self.library.create(name, source=source)
        if activate:
            self.host.switch_profile(created.profile_id, confirm=False)
        self.refresh()
        self.status.set(f"Создан профиль {name!r}")
        return created.profile_id

    def create_dialog(self) -> None:
        window = tk.Toplevel(self)
        window.title("Новый профиль")
        window.transient(self)
        window.grab_set()
        ttk.Label(window, text="Название").grid(row=0, column=0, padx=10, pady=8, sticky="w")
        name = ttk.Entry(window, width=36)
        name.grid(row=0, column=1, padx=10, pady=8)
        ttk.Label(window, text="Основа").grid(row=1, column=0, padx=10, pady=8, sticky="w")
        bases = ["Пустой профиль", "Текущий профиль"] + [
            f"Копия: {item['name']}" for item in self.summaries
        ]
        base = ttk.Combobox(window, values=bases, state="readonly", width=33)
        base.current(0)
        base.grid(row=1, column=1, padx=10, pady=8)
        activate = tk.BooleanVar(value=False)
        ttk.Checkbutton(window, text="Сделать активным", variable=activate).grid(
            row=2, column=1, sticky="w", padx=10, pady=(0, 8)
        )

        def submit() -> None:
            try:
                label = name.get().strip()
                choice = base.current()
                base_id = None
                if choice == 1:
                    base_id = self.host.profile.profile_id or None
                elif choice >= 2:
                    base_id = self.summaries[choice - 2]["id"]
                self.create_profile(label, base_id=base_id, activate=activate.get())
            except (ProfileLibraryError, RuntimeError) as exc:
                messagebox.showerror("Профиль", str(exc), parent=window)
                return
            window.destroy()

        ttk.Button(window, text="Создать", command=submit).grid(
            row=3, column=1, sticky="e", padx=10, pady=(0, 10)
        )

    def duplicate_selected(self) -> None:
        profile_id = self.selected_id or self.host.profile.profile_id
        if not profile_id:
            return
        name = simpledialog.askstring("Копия профиля", "Название копии", parent=self)
        if not name:
            return
        try:
            self.library.duplicate(profile_id, name)
        except ProfileLibraryError as exc:
            messagebox.showerror("Профиль", str(exc), parent=self)
            return
        self.refresh()

    def rename_selected(self) -> None:
        if not self.selected_id:
            return
        current = next(
            (item["name"] for item in self.summaries if item["id"] == self.selected_id),
            "",
        )
        name = simpledialog.askstring(
            "Переименовать профиль", "Новое название", initialvalue=current, parent=self
        )
        if not name:
            return
        try:
            self.library.rename(self.selected_id, name)
        except ProfileLibraryError as exc:
            messagebox.showerror("Профиль", str(exc), parent=self)
            return
        self.refresh()

    def switch_selected(self) -> None:
        if not self.selected_id:
            return
        item = next(
            (item for item in self.summaries if item["id"] == self.selected_id), None
        )
        if item is None:
            return
        if not messagebox.askyesno(
            "Переключение профиля",
            f"Активным станет профиль «{item['name']}».\n"
            "Источники, история и статистика будут перезагружены.",
            parent=self,
        ):
            return
        try:
            self.host.switch_profile(self.selected_id)
        except (ProfileLibraryError, RuntimeError, ValueError) as exc:
            messagebox.showerror("Профиль", str(exc), parent=self)
            return
        self.refresh()

    def delete_selected(self) -> None:
        if not self.selected_id:
            return
        item = next(
            (item for item in self.summaries if item["id"] == self.selected_id), None
        )
        if item is None:
            return
        if not messagebox.askyesno(
            "Удаление профиля",
            f"Удалить профиль «{item['name']}»? Он будет перемещён в корзину "
            "и его можно восстановить.",
            parent=self,
        ):
            return
        try:
            self.library.delete(self.selected_id)
        except ProfileLibraryError as exc:
            messagebox.showerror("Профиль", str(exc), parent=self)
            return
        self.selected_id = ""
        self.refresh()
        self.status.set("Профиль перемещён в корзину")

    # ---------------------------------------------------------------- file IO
    def export_selected(self) -> None:
        profile_id = self.selected_id
        if not profile_id:
            return
        target = filedialog.asksaveasfilename(
            parent=self,
            title="Экспорт профиля",
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
            initialfile="profile.json",
        )
        if not target:
            return
        try:
            path = self.library.export_file(profile_id, target)
        except (ProfileLibraryError, OSError) as exc:
            messagebox.showerror("Профиль", str(exc), parent=self)
            return
        self.status.set(f"Профиль экспортирован: {path}")

    def import_dialog(self) -> None:
        source = filedialog.askopenfilename(
            parent=self,
            title="Импорт профиля",
            filetypes=[("JSON", "*.json")],
        )
        if not source:
            return
        name = simpledialog.askstring(
            "Импорт профиля",
            "Название нового профиля",
            initialvalue=Path(source).stem,
            parent=self,
        )
        if not name:
            return
        try:
            imported = self.library.import_file(source, name, activate=False)
        except (ProfileLibraryError, OSError) as exc:
            messagebox.showerror("Профиль", str(exc), parent=self)
            return
        self.selected_id = imported.profile_id
        self.refresh()

    def restore_dialog(self) -> None:
        entries = self.library.list_trash()
        if not entries:
            messagebox.showinfo("Корзина", "В корзине нет профилей", parent=self)
            return
        window = tk.Toplevel(self)
        window.title("Восстановление профиля")
        window.transient(self)
        window.grab_set()
        listing = tk.Listbox(window, width=60, height=min(10, len(entries)))
        listing.pack(fill="both", expand=True, padx=10, pady=10)
        for entry in entries:
            listing.insert(
                "end", f"{entry['name']}  ({entry.get('deleted_at') or '—'})"
            )
        listing.selection_set(0)

        def restore() -> None:
            selected = listing.curselection()
            if not selected:
                return
            try:
                self.library.restore(entries[selected[0]]["trash_id"])
            except ProfileLibraryError as exc:
                messagebox.showerror("Профиль", str(exc), parent=window)
                return
            window.destroy()
            self.refresh()

        ttk.Button(window, text="Восстановить", command=restore).pack(
            anchor="e", padx=10, pady=(0, 10)
        )

    def show_details(self) -> None:
        if not self.selected_id:
            return
        summary = next(
            (item for item in self.summaries if item["id"] == self.selected_id),
            {"id": self.selected_id},
        )
        problems = self.library.validate(self.selected_id)
        text = json.dumps(summary, ensure_ascii=False, indent=2)
        if problems:
            text += "\n\nПроблемы:\n- " + "\n- ".join(problems)
        window = tk.Toplevel(self)
        window.title("Детали профиля")
        window.geometry("720x420")
        widget = tk.Text(window, wrap="word")
        widget.pack(fill="both", expand=True)
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def migrate_selected(self) -> None:
        if not self.selected_id:
            return
        try:
            self.library.migrate(self.selected_id)
        except ProfileLibraryError as exc:
            messagebox.showerror("Профиль", str(exc), parent=self)
            return
        self.refresh()
        self.status.set("Схема профиля обновлена без изменения настроек")

    def clear_active(self) -> None:
        if not messagebox.askyesno(
            "Сбросить активный профиль",
            "Снять отметку Active, не удаляя профили? При следующем запуске "
            "будет использован legacy profile.json.",
            parent=self,
        ):
            return
        self.library.clear_active()
        self.refresh()
        self.status.set("Active сброшен; профили сохранены")

    def migrate_legacy(self) -> None:
        if not messagebox.askyesno(
            "Миграция legacy-профиля",
            "Создать профиль библиотеки из текущего profile.json?\n"
            "Старый файл не изменяется.",
            parent=self,
        ):
            return
        try:
            created = self.library.migrate_legacy(default_store())
        except ProfileLibraryError as exc:
            messagebox.showerror("Профиль", str(exc), parent=self)
            return
        self.refresh()
        self.status.set(
            "Создан профиль библиотеки. Переключитесь на него, когда будете готовы."
        )


__all__ = ["ProfilesPanel"]
