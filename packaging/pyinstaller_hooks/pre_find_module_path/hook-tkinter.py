"""Keep tkinter discoverable when Tcl cannot initialize during the build."""


def pre_find_module_path(_hook_api):
    # The admin spec supplies Tcl/Tk binaries and data explicitly.
    return None
