from cve_scanner.versions import compare_versions, is_resolved, lowest_fixed


def test_igual_o_mayor_esta_resuelto():
    assert is_resolved("1.2.3", "1.2.3")
    assert is_resolved("1.2.4", "1.2.3")
    assert is_resolved("1.10.0", "1.9.0")
    assert is_resolved("v1.2.3", "1.2.0")


def test_menor_no_esta_resuelto():
    assert not is_resolved("1.2.3", "1.2.4")
    assert not is_resolved("1.0.0", "1.2.0, 2.0.0")


def test_paquete_ausente_esta_resuelto_aunque_no_haya_fix():
    assert is_resolved("1.0.0", None, package_present=False)
    assert is_resolved(None, None, package_present=False)


def test_sin_version_instalada_o_sin_fix_no_esta_resuelto():
    assert not is_resolved("", "1.2.0")
    assert not is_resolved("1.2.0", None)
    assert not is_resolved("1.2.0", "")


def test_operador_y_varias_versiones():
    assert lowest_fixed(">= 1.4.0, 2.0.0") == "1.4.0"
    assert is_resolved("1.4.0", ">= 1.4.0, 2.0.0")
    assert not is_resolved("1.3.9", ">= 1.4.0, 2.0.0")


def test_comparacion_numerica_cuando_packaging_no_parsea():
    assert compare_versions("1.24.0-1", "1.24.0-2") < 0
    assert compare_versions("1:2.0.0", "2.0.0") == 0


def test_version_vacia_no_se_considera_fix():
    assert lowest_fixed(None) is None
    assert lowest_fixed("  ") is None
