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

import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.RowSorter;
import javax.swing.SortOrder;
import javax.swing.table.TableRowSorter;
import org.jtools.cvescanner.cvss.Severity;
import org.jtools.cvescanner.i18n.I18n;
import org.jtools.cvescanner.ignore.IgnoredFinding;
import org.jtools.cvescanner.model.Ecosystem;
import org.jtools.cvescanner.model.Unresolved;
import org.jtools.cvescanner.version.Versions;

/**
 * The window's two plain tables, the dependencies not checked and the findings set aside, as they look: their columns,
 * known by their key and titled in the language in use, their sorting, their renderers, the filters they show through.
 * The findings grouped by package version are FindingsTable's; what a click or a menu does is TableActions'.
 */
final class FindingTables {

    private static final List<Column<IgnoredFinding>> IGNORED_COLUMNS = List.of(
            new Column<IgnoredFinding>("column.severity", Severity.class, 175, i -> i.finding().severity()),
            new Column<IgnoredFinding>("column.env", Double.class, 140, i -> i.finding().envScore()),
            new Column<IgnoredFinding>("column.ecosystem", String.class, 100, i -> i.finding().ecosystem().id()),
            new Column<IgnoredFinding>("column.package", String.class, 300, i -> i.finding().pkg()),
            new Column<IgnoredFinding>("column.version", String.class, 95, i -> i.finding().displayVersion()),
            new Column<IgnoredFinding>("column.cve", String.class, 130, i -> i.finding().cveText()),
            new Column<IgnoredFinding>("column.advisory", String.class, 150, i -> i.finding().id()),
            new Column<IgnoredFinding>("column.until", String.class, 110, i -> i.rule().until() == null ? "—" : i.rule().until().toString()),
            new Column<IgnoredFinding>("column.reason", String.class, 330, i -> i.rule().reason()),
            new Column<IgnoredFinding>("column.ignoredBy", String.class, 160, i -> i.rule().fromVex() ? "VEX " + i.rule().source()
                    : I18n.text("column.ignoredBy.line", i.rule().line())),
            new Column<IgnoredFinding>("column.file", String.class, 220, i -> i.finding().file()));
    private static final List<Column<Unresolved>> UNRESOLVED_COLUMNS = List.of(
            new Column<Unresolved>("column.ecosystem", String.class, 75, u -> u.ecosystem().id()),
            new Column<Unresolved>("column.package", String.class, 300, Unresolved::name),
            new Column<Unresolved>("column.declared", String.class, 160, Unresolved::declared),
            new Column<Unresolved>("column.reason", String.class, 330, u -> u.reason().text()),
            new Column<Unresolved>("column.file", String.class, 300, Unresolved::file));

    private final I18nLabels labels;
    final ListTableModel<Unresolved> unresolvedModel = new ListTableModel<>(UNRESOLVED_COLUMNS);
    final ListTableModel<IgnoredFinding> ignoredModel = new ListTableModel<>(IGNORED_COLUMNS);
    final JTable unresolvedTable = new ScrollingTable(unresolvedModel);
    final JTable ignoredTable = new ScrollingTable(ignoredModel);
    final TableRowSorter<ListTableModel<Unresolved>> unresolvedSorter = new TableRowSorter<>(unresolvedModel);
    final TableRowSorter<ListTableModel<IgnoredFinding>> ignoredSorter = new TableRowSorter<>(ignoredModel);

    FindingTables(I18nLabels labels) {
        this.labels = labels;
        Comparator<String> version = (a, b) -> Versions.compareMaven(a.replace(" ≈", "").replace("—", ""),
                b.replace(" ≈", "").replace("—", ""));
        setup(unresolvedTable, unresolvedSorter, UNRESOLVED_COLUMNS);
        setup(ignoredTable, ignoredSorter, IGNORED_COLUMNS);
        ignoredSorter.setComparator(column(IGNORED_COLUMNS, "column.version"), version);
        ignoredSorter.setSortKeys(List.of(new RowSorter.SortKey(0, SortOrder.DESCENDING),
                new RowSorter.SortKey(column(IGNORED_COLUMNS, "column.env"), SortOrder.DESCENDING)));
        ignoredTable.getColumnModel().getColumn(column(IGNORED_COLUMNS, "column.env")).setCellRenderer(new ScoreRenderer(true));
    }

    static <T> int column(List<Column<T>> columns, String key) {
        for (int i = 0; i < columns.size(); i++) if (columns.get(i).key().equals(key)) return i;
        throw new IllegalArgumentException(key);
    }

    private <T> void setup(JTable table, TableRowSorter<ListTableModel<T>> sorter, List<Column<T>> columns) {
        table.setRowSorter(sorter);
        table.setRowHeight(30);
        table.setAutoCreateRowSorter(false);
        table.setFillsViewportHeight(true);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        table.setDefaultRenderer(Severity.class, new SeverityRenderer());
        table.setDefaultRenderer(String.class, new TextRenderer());
        table.getTableHeader().setReorderingAllowed(true);
        for (int c = 0; c < columns.size(); c++) {
            var col = table.getColumnModel().getColumn(c);
            col.setPreferredWidth(columns.get(c).width());
            col.setMinWidth(ScrollingTable.MIN_WIDTH);
        }
        // the headers in the language in use: each column by its model index, wherever it was dragged
        labels.on(() -> {
            for (int c = 0; c < table.getColumnCount(); c++) {
                var col = table.getColumnModel().getColumn(c);
                col.setHeaderValue(I18n.text(columns.get(col.getModelIndex()).key()));
            }
            table.getTableHeader().repaint();
        });
        sorter.setSortsOnUpdates(true);
    }

    /** The rows of the ecosystem chosen (null: all) that the search lets through. */
    void filter(List<String> terms, Ecosystem ecosystem) {
        unresolvedSorter.setRowFilter(new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends ListTableModel<Unresolved>, ? extends Integer> e) {
                var u = e.getModel().row(e.getIdentifier());
                return (ecosystem == null || u.ecosystem() == ecosystem) && matchesSearch(e, terms, "");
            }
        });
        ignoredSorter.setRowFilter(new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends ListTableModel<IgnoredFinding>, ? extends Integer> e) {
                var i = e.getModel().row(e.getIdentifier());
                return (ecosystem == null || i.finding().ecosystem() == ecosystem) && matchesSearch(e, terms, i.rule().reason());
            }
        });
    }

    /** Every word searched is in a column of the row, or in the extra text given (the reason a finding is set aside). */
    private static <M extends ListTableModel<?>> boolean matchesSearch(RowFilter.Entry<? extends M, ? extends Integer> e,
                                                                       List<String> terms, String extra) {
        if (terms.isEmpty()) return true;
        var sb = new StringBuilder(extra);
        for (int c = 0; c < e.getValueCount(); c++) sb.append('\u0001').append(e.getStringValue(c));
        String hay = sb.toString().toLowerCase(Locale.ROOT);
        return terms.stream().allMatch(hay::contains);
    }

    IgnoredFinding selectedIgnored() {
        int row = ignoredTable.getSelectedRow();
        return row < 0 ? null : ignoredModel.row(ignoredTable.convertRowIndexToModel(row));
    }
}
