package org.jtools.cvescanner;

/*-
 * #%L
 * CVEScanner
 * %%
 * Copyright (C) 2026 jtools.org
 * %%
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 * #L%
 */

import java.awt.Component;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import javax.swing.AbstractAction;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableCellRenderer;
import org.jtools.cvescanner.cvss.Severity;
import org.jtools.cvescanner.i18n.I18n;
import org.jtools.cvescanner.model.Ecosystem;
import org.jtools.cvescanner.model.Finding;
import org.jtools.cvescanner.model.FindingFilter;
import org.jtools.cvescanner.model.PackageSummary;

/**
 * The findings grouped by package version (FindingGroups) as the window shows them: a package version's row in bold,
 * its ▸ opening its findings below it, its tick for Apply fixes; the ▾ filters of its headers (HeaderFilters); the row
 * selected, kept through a filter or a sort. What a finding's double-click means and the menus are TableActions'.
 */
final class FindingsTable {

    /** A package version, as the table groups and ticks it: its rows are rebuilt by the filters, its ticks stay. */
    record PackageKey(Ecosystem ecosystem, String pkg, String version) {
        static PackageKey of(PackageSummary p) {
            return new PackageKey(p.ecosystem(), p.pkg(), p.version());
        }

        static PackageKey of(Finding f) {
            return new PackageKey(f.ecosystem(), f.pkg(), f.version());
        }
    }

    /** The package versions ticked for Apply fixes. */
    final Set<PackageKey> ticked = new LinkedHashSet<>();
    /** Told whenever a tick changes. */
    Runnable onTicked = () -> { };
    /** The findings of the scan, the ignore file's set aside: those the table shows from. */
    private List<Finding> all = List.of();
    private final FindingGroups groups = new FindingGroups(ticked, () -> onTicked.run());
    final ScrollingTable table = new ScrollingTable(groups);
    /** The ▾ in each header: the values to show, column by column; a click elsewhere on a header sorts. */
    final HeaderFilters headerFilters;
    /** Told whenever the values ticked in a header change. */
    Runnable onHeaderFilter = () -> { };
    /** Told of a double-click on a finding's row (a package version's opens or closes). */
    Consumer<Finding> onFindingDoubleClicked = _ -> { };
    /** The filters last applied: the export leaves out what they leave out. */
    private FindingFilter facets = FindingFilter.NONE;

    FindingsTable(I18nLabels labels) {
        var t = table;
        t.setRowHeight(30);
        t.setFillsViewportHeight(true);
        t.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        t.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        t.setDefaultRenderer(Severity.class, new SeverityRenderer());
        t.setDefaultRenderer(String.class, new TextRenderer());
        t.setDefaultRenderer(Boolean.class, new TickRenderer(t.getDefaultRenderer(Boolean.class)));
        t.strongRow(row -> groups.row(row) instanceof FindingGroups.Group);
        t.getTableHeader().setReorderingAllowed(true);
        var columns = groups.columns();
        for (int c = 0; c < columns.size(); c++) {
            var col = t.getColumnModel().getColumn(c);
            col.setPreferredWidth(columns.get(c).width());
            col.setMinWidth(c == FindingGroups.EXPAND ? 28 : ScrollingTable.MIN_WIDTH);
        }
        t.getColumnModel().getColumn(FindingGroups.BASE).setCellRenderer(new ScoreRenderer(false));
        t.getColumnModel().getColumn(FindingGroups.ENV).setCellRenderer(new ScoreRenderer(true));
        var expand = new DefaultTableCellRenderer();
        expand.setHorizontalAlignment(SwingConstants.CENTER);
        t.getColumnModel().getColumn(FindingGroups.EXPAND).setCellRenderer(expand);
        labels.on(() -> {
            for (int c = 0; c < t.getColumnCount(); c++) {
                var col = t.getColumnModel().getColumn(c);
                col.setHeaderValue(c == FindingGroups.EXPAND ? "" : I18n.text(columns.get(col.getModelIndex()).key()));
            }
            t.getTableHeader().repaint();
        });
        labels.tip(t.getTableHeader(), "column.header.tip");
        t.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (!SwingUtilities.isLeftMouseButton(e)) return;
                int column = t.columnAtPoint(e.getPoint());
                boolean expandColumn = t.convertColumnIndexToModel(column) == FindingGroups.EXPAND;
                if (e.getClickCount() == 1 && expandColumn) toggle(t.rowAtPoint(e.getPoint()), null);
                if (e.getClickCount() != 2 || isTickColumn(column)) return;   // a tick, not a look
                if (packageSelected()) {
                    if (!expandColumn) toggle(selectedRow(), null);   // the ▸ toggles on one click
                    return;
                }
                var f = selectedFinding();
                if (f != null) onFindingDoubleClicked.accept(f);
            }
        });
        bind(KeyEvent.VK_RIGHT, "open", true);
        bind(KeyEvent.VK_LEFT, "close", false);
        headerFilters = new HeaderFilters(t, c -> groups.columns().get(c).filter(), () -> all, HeaderFilters::text,
                () -> onHeaderFilter.run(), new HeaderFilters.Sorting() {
                    public int column() { return groups.sortColumn(); }
                    public boolean ascending() { return groups.ascending(); }
                    public void sortBy(int column) { keepingSelection(() -> groups.sortBy(column)); }
                });
    }

    /** → opens the package version selected, ← closes it, or goes from a finding up to its package's row. */
    private void bind(int key, String name, boolean open) {
        table.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(key, 0), name);
        table.getActionMap().put(name, new AbstractAction() {
            @Override
            public void actionPerformed(java.awt.event.ActionEvent e) {
                int row = table.getSelectedRow();
                if (row < 0) return;
                if (groups.row(row) instanceof FindingGroups.Child c && !open) selectRow(groups.rowOf(c.group().key()));
                else toggle(row, open);
            }
        });
    }

    /** The package version of this row opened or closed (null: the other way), its row then selected. */
    private void toggle(int row, Boolean open) {
        if (row < 0 || !(groups.row(row) instanceof FindingGroups.Group g)) return;
        groups.toggle(g, open == null ? !groups.expanded(g) : open);
        selectRow(groups.rowOf(g.key()));
    }

    /** Whether the row selected is a package version's: a double-click on it opens or closes it. */
    private boolean packageSelected() {
        int row = table.getSelectedRow();
        return row >= 0 && groups.row(row) instanceof FindingGroups.Group;
    }

    /** Whether this column is the ticks', wherever it was dragged. */
    private boolean isTickColumn(int viewColumn) {
        return viewColumn >= 0 && table.convertColumnIndexToModel(viewColumn) == FindingGroups.FIX;
    }

    /**
     * A package version the Apply fixes button can act on: a Maven or npm package a project declares, with a version
     * that fixes it; not a component off-the-shelf, a Python package, nor what an installed product ships.
     */
    static boolean fixable(PackageSummary p) {
        return (p.ecosystem() == Ecosystem.MAVEN || p.ecosystem() == Ecosystem.NPM) && !p.installed() && !p.fixedIn().isEmpty();
    }

    /** A tick where it can be set, nothing where it cannot (a package not fixable, a finding's row). */
    private static final class TickRenderer implements TableCellRenderer {
        private final TableCellRenderer box;
        private final JLabel none = new JLabel();

        TickRenderer(TableCellRenderer box) {
            this.box = box;
            none.setOpaque(true);
        }

        @Override
        public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int row, int col) {
            if (v != null) return box.getTableCellRendererComponent(t, v, sel, focus, row, col);
            none.setBackground(sel ? t.getSelectionBackground() : t.getBackground());
            return none;
        }
    }

    /** The findings of a scan the table shows from, the ignore file's set aside; the packages opened that it still has stay so. */
    void setFindings(List<Finding> findings) {
        all = List.copyOf(findings);
        groups.retainOpened(findings.stream().map(PackageKey::of).collect(Collectors.toSet()));
    }

    List<Finding> allFindings() {
        return all;
    }

    /** The findings the filters, the headers' ▾ and the search let through, package by package: opened or not. */
    List<Finding> shownFindings() {
        return groups.findings();
    }

    /** How many package versions the filters let through. */
    int shownPackages() {
        return groups.packages();
    }

    /** Selects this finding's row, its package opened for it, scrolled to; false when it is not let through. */
    boolean select(Finding f) {
        int row = groups.rowOf(f);
        if (row >= 0) selectRow(row);
        return row >= 0;
    }

    /** The row selected, -1 for none. */
    int selectedRow() {
        return table.getSelectedRow();
    }

    /** Selects the row at this place, the last when there are fewer; none when the table is empty. */
    void selectRow(int row) {
        int rows = table.getRowCount();
        if (rows == 0 || row < 0) return;
        int r = Math.min(row, rows - 1);
        table.setRowSelectionInterval(r, r);
        table.scrollRectToVisible(table.getCellRect(r, 0, true));
    }

    /** The finding of the row selected; for a package version's row, its most severe finding. */
    Finding selectedFinding() {
        int row = table.getSelectedRow();
        if (row < 0) return null;
        return switch (groups.row(row)) {
            case FindingGroups.Child c -> c.finding();
            case FindingGroups.Group g -> g.worst();
        };
    }

    /** The package version of the row selected, or of its finding. */
    PackageSummary selectedPackage() {
        int row = table.getSelectedRow();
        if (row < 0) return null;
        return switch (groups.row(row)) {
            case FindingGroups.Child c -> c.group().summary();
            case FindingGroups.Group g -> g.summary();
        };
    }

    FindingFilter facets() {
        return facets;
    }

    /** Something done to the rows, the row selected before selected again: the same finding or package version. */
    private void keepingSelection(Runnable change) {
        int row = table.getSelectedRow();
        FindingGroups.Row before = row < 0 ? null : groups.row(row);
        change.run();
        switch (before) {
            case FindingGroups.Child c -> {
                int r = rowOfShown(c.finding());
                selectRow(r >= 0 ? r : groups.rowOf(c.group().key()));   // its package closed: the package's row
            }
            case FindingGroups.Group g -> selectRow(groups.rowOf(g.key()));
            case null, default -> { }
        }
    }

    /** The row of this finding if it is shown, its package left closed or open as it is; -1 otherwise. */
    private int rowOfShown(Finding f) {
        for (int i = 0; i < groups.getRowCount(); i++)
            if (groups.row(i) instanceof FindingGroups.Child c && FindingGroups.same(c.finding(), f)) return i;
        return -1;
    }

    /**
     * The findings the facets, the values ticked in the headers and the search let through, grouped by package
     * version: every one opened while searching.
     */
    void filter(FindingFilter facets, List<String> terms) {
        this.facets = facets;
        var shown = all.stream().filter(f -> facets.test(f) && headerFilters.test(f) && matchesSearch(f, terms)).toList();
        keepingSelection(() -> groups.show(shown, !terms.isEmpty()));
    }

    /** Every word searched is in one of the finding's columns, its package's, or its aliases. */
    private boolean matchesSearch(Finding f, List<String> terms) {
        if (terms.isEmpty()) return true;
        var sb = new StringBuilder(String.join(" ", f.aliases()));
        for (var c : groups.columns()) {
            Object v = c.filter() != null ? c.filter().apply(f) : null;
            if (v != null) sb.append('\u0001').append(HeaderFilters.text(v));
        }
        String hay = sb.toString().toLowerCase(Locale.ROOT);
        return terms.stream().allMatch(hay::contains);
    }
}
