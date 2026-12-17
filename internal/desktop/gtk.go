package desktop

import (
	"fmt"
	"unsafe"

	"github.com/ebitengine/purego"
)

type widget uintptr

type gtk struct {
	visible, noShowAll func(widget, int32)
	scrollAdjustment   func(widget) widget
	adjustmentSet      func(widget, float64)
	expander           func(string) widget
	valign             func(widget, int32)
	labelGet           func(widget) string
	buttonSet          func(widget, string)
	atom               func(string, int32) widget
	clipboard          func(widget, widget) widget
	clipboardSet       func(widget, string, int32)

	checkButton           func(string) widget
	toggleGet             func(widget) int32
	toggleSet             func(widget, int32)
	timeout               func(uint32, uintptr, uintptr) uint32
	init                  func(uintptr, uintptr) int32
	main, quit            func()
	window                func(int32) widget
	windowSetIcon         func(widget, widget)
	title                 func(widget, string)
	size                  func(widget, int32, int32)
	transient             func(widget, widget)
	modal                 func(widget, int32)
	box                   func(int32, int32) widget
	pack                  func(widget, widget, int32, int32, uint32)
	border                func(widget, uint32)
	add                   func(widget, widget)
	show, destroy         func(widget)
	sensitive             func(widget, int32)
	label                 func(string) widget
	labelText             func(widget, string)
	align                 func(widget, float32)
	wrap                  func(widget, int32)
	ellipsize             func(widget, int32)
	selectable            func(widget, int32)
	tooltip               func(widget, string)
	button                func(string) widget
	entry                 func() widget
	entrySet              func(widget, string)
	entryVisible          func(widget, int32)
	entryActivatesDefault func(widget, int32)
	isSensitive           func(widget) int32
	entryText             func(widget) string
	placeholder           func(widget, string)
	combo                 func() widget
	comboAppend           func(widget, string)
	comboSet              func(widget, int32)
	comboGet              func(widget) int32
	stack                 func() widget
	stackAdd              func(widget, widget, string, string)
	stackSet              func(widget, string)
	stackVisible          func(widget) string
	sidebar               func() widget
	sidebarStack          func(widget, widget)
	width                 func(widget, int32, int32)
	homogeneous           func(widget, int32)
	comboClear            func(widget)
	headerBar             func() widget
	headerTitle           func(widget, string)
	headerClose           func(widget, int32)
	titlebar              func(widget, widget)
	linkButton            func(string, string) widget
	image                 func(string, int32) widget
	imageFromPixbuf       func(widget) widget
	pixbufLoader          func() widget
	pixbufLoaderWrite     func(widget, *byte, uintptr, uintptr) int32
	pixbufLoaderClose     func(widget, uintptr) int32
	pixbufLoaderPixbuf    func(widget) widget
	pixbufScale           func(widget, int32, int32, int32) widget
	wrapMode              func(widget, int32)
	maxLabelWidth         func(widget, int32)
	scroll                func(uintptr, uintptr) widget
	scrollPolicy          func(widget, int32, int32)
	list                  func() widget
	listInsert            func(widget, widget, int32)
	activateOnSingleClick func(widget, int32)
	listRow               func(widget, int32) widget
	selected              func(widget) widget
	selectRow             func(widget, widget)
	rowIndex              func(widget) int32
	dialog                func() widget
	dialogArea            func(widget) widget
	dialogButton          func(widget, string, int32) widget
	dialogDefault         func(widget, int32)
	dialogRun             func(widget) int32
	native                func(string, widget, int32, string, string) widget
	nativeRun             func(widget) int32
	nativeDestroy         func(widget)
	filename              func(widget) unsafe.Pointer
	currentName           func(widget, string)
	overwrite             func(widget, int32)
	signal                func(widget, string, uintptr, uintptr, uintptr, int32) uint64
	context               func(widget) widget
	addClass              func(widget, string)
	style                 func() widget
	loadStyle             func(widget, string, int, uintptr) int32
	screen                func() widget
	applyStyle            func(widget, widget, uint32)
	free                  func(unsafe.Pointer)
	unref                 func(widget)
}

func loadGTK() (*gtk, error) {
	lookup, err := gtkLookup()
	if err != nil {
		return nil, err
	}
	g := new(gtk)
	for _, binding := range []struct {
		target any
		symbol string
	}{
		{&g.init, "gtk_init_check"},
		{&g.expander, "gtk_expander_new"}, {&g.valign, "gtk_widget_set_valign"},
		{&g.labelGet, "gtk_label_get_text"}, {&g.buttonSet, "gtk_button_set_label"},
		{&g.atom, "gdk_atom_intern"}, {&g.clipboard, "gtk_widget_get_clipboard"},
		{&g.clipboardSet, "gtk_clipboard_set_text"},
		{&g.main, "gtk_main"}, {&g.quit, "gtk_main_quit"},
		{&g.window, "gtk_window_new"}, {&g.title, "gtk_window_set_title"}, {&g.size, "gtk_window_set_default_size"},
		{&g.windowSetIcon, "gtk_window_set_icon"},
		{&g.transient, "gtk_window_set_transient_for"}, {&g.modal, "gtk_window_set_modal"},
		{&g.box, "gtk_box_new"}, {&g.pack, "gtk_box_pack_start"},
		{&g.border, "gtk_container_set_border_width"}, {&g.add, "gtk_container_add"},
		{&g.visible, "gtk_widget_set_visible"}, {&g.noShowAll, "gtk_widget_set_no_show_all"},
		{&g.scrollAdjustment, "gtk_scrolled_window_get_vadjustment"}, {&g.adjustmentSet, "gtk_adjustment_set_value"},
		{&g.show, "gtk_widget_show_all"}, {&g.destroy, "gtk_widget_destroy"},
		{&g.sensitive, "gtk_widget_set_sensitive"}, {&g.tooltip, "gtk_widget_set_tooltip_text"},
		{&g.label, "gtk_label_new"}, {&g.labelText, "gtk_label_set_text"},
		{&g.align, "gtk_label_set_xalign"}, {&g.wrap, "gtk_label_set_line_wrap"},
		{&g.ellipsize, "gtk_label_set_ellipsize"}, {&g.selectable, "gtk_label_set_selectable"},
		{&g.button, "gtk_button_new_with_label"}, {&g.checkButton, "gtk_check_button_new_with_label"},
		{&g.toggleGet, "gtk_toggle_button_get_active"}, {&g.toggleSet, "gtk_toggle_button_set_active"}, {&g.entry, "gtk_entry_new"},
		{&g.entrySet, "gtk_entry_set_text"}, {&g.entryText, "gtk_entry_get_text"},
		{&g.entryVisible, "gtk_entry_set_visibility"},
		{&g.entryActivatesDefault, "gtk_entry_set_activates_default"},
		{&g.isSensitive, "gtk_widget_is_sensitive"},
		{&g.placeholder, "gtk_entry_set_placeholder_text"},
		{&g.combo, "gtk_combo_box_text_new"}, {&g.comboAppend, "gtk_combo_box_text_append_text"},
		{&g.comboSet, "gtk_combo_box_set_active"}, {&g.comboGet, "gtk_combo_box_get_active"},
		{&g.stack, "gtk_stack_new"}, {&g.stackAdd, "gtk_stack_add_titled"},
		{&g.stackSet, "gtk_stack_set_visible_child_name"}, {&g.stackVisible, "gtk_stack_get_visible_child_name"},
		{&g.sidebar, "gtk_stack_sidebar_new"}, {&g.sidebarStack, "gtk_stack_sidebar_set_stack"},
		{&g.width, "gtk_widget_set_size_request"}, {&g.homogeneous, "gtk_box_set_homogeneous"},
		{&g.comboClear, "gtk_combo_box_text_remove_all"},
		{&g.headerBar, "gtk_header_bar_new"}, {&g.headerTitle, "gtk_header_bar_set_title"},
		{&g.headerClose, "gtk_header_bar_set_show_close_button"}, {&g.titlebar, "gtk_window_set_titlebar"},
		{&g.linkButton, "gtk_link_button_new_with_label"}, {&g.image, "gtk_image_new_from_icon_name"},
		{&g.imageFromPixbuf, "gtk_image_new_from_pixbuf"}, {&g.pixbufLoader, "gdk_pixbuf_loader_new"},
		{&g.pixbufLoaderWrite, "gdk_pixbuf_loader_write"}, {&g.pixbufLoaderClose, "gdk_pixbuf_loader_close"},
		{&g.pixbufLoaderPixbuf, "gdk_pixbuf_loader_get_pixbuf"}, {&g.pixbufScale, "gdk_pixbuf_scale_simple"},
		{&g.wrapMode, "gtk_label_set_line_wrap_mode"}, {&g.maxLabelWidth, "gtk_label_set_max_width_chars"},
		{&g.scroll, "gtk_scrolled_window_new"}, {&g.scrollPolicy, "gtk_scrolled_window_set_policy"},
		{&g.list, "gtk_list_box_new"}, {&g.listInsert, "gtk_list_box_insert"},
		{&g.activateOnSingleClick, "gtk_list_box_set_activate_on_single_click"},
		{&g.listRow, "gtk_list_box_get_row_at_index"}, {&g.selected, "gtk_list_box_get_selected_row"},
		{&g.selectRow, "gtk_list_box_select_row"}, {&g.rowIndex, "gtk_list_box_row_get_index"},
		{&g.dialog, "gtk_dialog_new"}, {&g.dialogArea, "gtk_dialog_get_content_area"},
		{&g.dialogButton, "gtk_dialog_add_button"}, {&g.dialogDefault, "gtk_dialog_set_default_response"},
		{&g.dialogRun, "gtk_dialog_run"},
		{&g.native, "gtk_file_chooser_native_new"}, {&g.nativeRun, "gtk_native_dialog_run"},
		{&g.nativeDestroy, "gtk_native_dialog_destroy"}, {&g.filename, "gtk_file_chooser_get_filename"},
		{&g.currentName, "gtk_file_chooser_set_current_name"}, {&g.overwrite, "gtk_file_chooser_set_do_overwrite_confirmation"},
		{&g.signal, "g_signal_connect_data"}, {&g.timeout, "g_timeout_add"},
		{&g.context, "gtk_widget_get_style_context"}, {&g.addClass, "gtk_style_context_add_class"},
		{&g.style, "gtk_css_provider_new"}, {&g.loadStyle, "gtk_css_provider_load_from_data"},
		{&g.screen, "gdk_screen_get_default"}, {&g.applyStyle, "gtk_style_context_add_provider_for_screen"},
		{&g.free, "g_free"}, {&g.unref, "g_object_unref"},
	} {
		symbol, err := lookup(binding.symbol)
		if err != nil {
			return nil, fmt.Errorf("загрузить %s: %w", binding.symbol, err)
		}
		purego.RegisterFunc(binding.target, symbol)
	}
	return g, nil
}

func (g *gtk) styleClass(w widget, style string) { g.addClass(g.context(w), style) }

func (g *gtk) text(s string) widget {
	w := g.label(s)
	g.align(w, 0)
	return w
}

func (g *gtk) choice(items []string, selected int32) widget {
	w := g.combo()
	for _, item := range items {
		g.comboAppend(w, item)
	}
	g.comboSet(w, selected)
	return w
}

func (g *gtk) chooseFile(parent widget, save bool, title, suggested string) string {
	action, accept := int32(0), "Открыть"
	if save {
		action, accept = 1, "Сохранить"
	}
	return g.choosePath(parent, action, title, accept, suggested)
}

func (g *gtk) choosePath(parent widget, action int32, title, accept, suggested string) string {
	w := g.native(title, parent, action, accept, "Отмена")
	defer g.unref(w)
	defer g.nativeDestroy(w)
	if action == 1 {
		g.currentName(w, suggested)
		g.overwrite(w, 1)
	}
	if g.nativeRun(w) != -3 {
		return ""
	}
	path := g.filename(w)
	if path == nil {
		return ""
	}
	defer g.free(path)
	var n int
	for *(*byte)(unsafe.Add(path, n)) != 0 {
		n++
	}
	return string(unsafe.Slice((*byte)(path), n))
}
