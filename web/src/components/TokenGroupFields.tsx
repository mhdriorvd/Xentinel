import type { DeviceGroup } from "../api/client";

export const NEW_GROUP_OPTION = "__new_group__";

export interface TokenGroupFieldsProps {
  idPrefix: string;
  groups: DeviceGroup[];
  autoAssign: boolean;
  onAutoAssignChange: (value: boolean) => void;
  selectedGroupId: string;
  onSelectedGroupIdChange: (value: string) => void;
  newGroupName: string;
  onNewGroupNameChange: (value: string) => void;
}

export function TokenGroupFields({
  idPrefix,
  groups,
  autoAssign,
  onAutoAssignChange,
  selectedGroupId,
  onSelectedGroupIdChange,
  newGroupName,
  onNewGroupNameChange,
}: TokenGroupFieldsProps) {
  const isCreatingNew = selectedGroupId === NEW_GROUP_OPTION;

  return (
    <fieldset
      className="m-0 p-3 rounded-md flex flex-col gap-3"
      style={{
        border: "1px solid var(--color-border)",
        backgroundColor: "var(--color-surface-subtle)",
      }}
    >
      <legend
        className="fs-2 font-semibold px-1"
        style={{ color: "var(--color-foreground)" }}
      >
        Grup Divisi Otomatis
      </legend>

      <div className="flex flex-col gap-2">
        <label className="flex items-start gap-2 fs-2">
          <input
            type="radio"
            name={`${idPrefix}-auto-group`}
            checked={!autoAssign}
            onChange={() => onAutoAssignChange(false)}
            className="mt-0.5"
          />
          <span>
            <strong style={{ color: "var(--color-foreground)" }}>
              Tidak (Tanpa Grup)
            </strong>
            <span
              className="block fs-1"
              style={{ color: "var(--color-muted-foreground)" }}
            >
              Perangkat masuk tanpa grup divisi dan bisa diatur manual nanti.
            </span>
          </span>
        </label>

        <label className="flex items-start gap-2 fs-2">
          <input
            type="radio"
            name={`${idPrefix}-auto-group`}
            checked={autoAssign}
            onChange={() => onAutoAssignChange(true)}
            className="mt-0.5"
          />
          <span>
            <strong style={{ color: "var(--color-foreground)" }}>
              Ya, otomatis masuk grup divisi
            </strong>
            <span
              className="block fs-1"
              style={{ color: "var(--color-muted-foreground)" }}
            >
              Setiap perangkat yang memakai token ini langsung masuk ke grup tujuan.
            </span>
          </span>
        </label>
      </div>

      {autoAssign && (
        <div className="flex flex-col gap-3 pt-1">
          <div className="flex flex-col gap-1.5">
            <label
              htmlFor={`${idPrefix}-group-select`}
              className="fs-2 font-medium"
              style={{ color: "var(--color-foreground)" }}
            >
              Pilih Grup Divisi
            </label>
            <select
              id={`${idPrefix}-group-select`}
              className="input-field"
              value={selectedGroupId}
              onChange={(e) => onSelectedGroupIdChange(e.target.value)}
            >
              <option value="">Pilih grup divisi...</option>
              {groups.map((grp) => (
                <option key={grp.id} value={grp.id}>
                  {grp.name}
                </option>
              ))}
              <option value={NEW_GROUP_OPTION}>
                + Buat grup divisi baru...
              </option>
            </select>
          </div>

          {isCreatingNew && (
            <div className="flex flex-col gap-1.5">
              <label
                htmlFor={`${idPrefix}-new-group-name`}
                className="fs-2 font-medium"
                style={{ color: "var(--color-foreground)" }}
              >
                Nama Grup Divisi Baru
              </label>
              <input
                id={`${idPrefix}-new-group-name`}
                type="text"
                maxLength={80}
                className="input-field"
                placeholder="Contoh: Finance, HR, Operasional"
                value={newGroupName}
                onChange={(e) => onNewGroupNameChange(e.target.value)}
                required
              />
            </div>
          )}
        </div>
      )}
    </fieldset>
  );
}
