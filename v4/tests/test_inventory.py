from forace_v4.inventory import scan_tree


def test_inventory_scans_regular_files_and_skips_symlinks(tmp_path):
    (tmp_path / "a.txt").write_text("alpha")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.txt").write_text("beta")
    (tmp_path / "link.txt").symlink_to(tmp_path / "a.txt")
    (tmp_path / "linked-dir").symlink_to(tmp_path / "sub", target_is_directory=True)

    result = scan_tree(tmp_path)
    paths = {item.entry.path for item in result.observations}
    assert len(paths) == 2
    assert any("link.txt" in error.path for error in result.errors)
    assert any("linked-dir" in error.path for error in result.errors)
