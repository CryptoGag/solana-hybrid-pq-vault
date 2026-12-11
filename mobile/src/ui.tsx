import { ReactNode } from "react";
import {
  ActivityIndicator,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from "react-native";

export const colors = {
  bg: "#0B1020",
  card: "#151B2F",
  line: "#2A3350",
  text: "#E8EEF9",
  muted: "#93A0BD",
  accent: "#8B7CFF",
  accentText: "#0B1020",
  ok: "#3DDC97",
  warn: "#FFC857",
  danger: "#FF5C7A",
};

export function Screen({ children }: { children: ReactNode }) {
  return (
    <ScrollView style={styles.screen} contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">
      {children}
    </ScrollView>
  );
}

export function Card({ children }: { children: ReactNode }) {
  return <View style={styles.card}>{children}</View>;
}

export function Title({ children }: { children: ReactNode }) {
  return <Text style={styles.title}>{children}</Text>;
}

export function Muted({ children }: { children: ReactNode }) {
  return <Text style={styles.muted}>{children}</Text>;
}

export function Banner({ tone, children }: { tone: "warn" | "danger" | "ok"; children: ReactNode }) {
  const background = tone === "danger" ? "#3A1824" : tone === "ok" ? "#123226" : "#3A3118";
  const color = tone === "danger" ? colors.danger : tone === "ok" ? colors.ok : colors.warn;
  return (
    <View style={[styles.banner, { backgroundColor: background }]}>
      <Text style={[styles.bannerText, { color }]}>{children}</Text>
    </View>
  );
}

export function Btn({
  label,
  onPress,
  disabled,
  tone = "accent",
}: {
  label: string;
  onPress: () => void;
  disabled?: boolean;
  tone?: "accent" | "ghost" | "danger";
}) {
  const background = tone === "danger" ? colors.danger : tone === "ghost" ? "transparent" : colors.accent;
  const color = tone === "accent" ? colors.accentText : colors.text;
  const border = tone === "ghost" ? colors.line : "transparent";
  return (
    <Pressable
      accessibilityRole="button"
      disabled={disabled}
      onPress={onPress}
      style={({ pressed }) => [
        styles.btn,
        { backgroundColor: background, borderColor: border, opacity: disabled ? 0.45 : pressed ? 0.8 : 1 },
      ]}
    >
      <Text style={[styles.btnText, { color }]}>{label}</Text>
    </Pressable>
  );
}

export function Field({
  label,
  value,
  onChangeText,
  placeholder,
  editable = true,
}: {
  label: string;
  value: string;
  onChangeText: (value: string) => void;
  placeholder?: string;
  editable?: boolean;
}) {
  return (
    <View style={styles.field}>
      <Text style={styles.label}>{label}</Text>
      <TextInput
        value={value}
        onChangeText={onChangeText}
        placeholder={placeholder}
        placeholderTextColor={colors.muted}
        editable={editable}
        autoCapitalize="none"
        autoCorrect={false}
        style={[styles.input, !editable && styles.inputLocked]}
      />
    </View>
  );
}

export function Busy({ label }: { label: string }) {
  return (
    <View style={styles.busy}>
      <ActivityIndicator color={colors.accent} />
      <Text style={styles.muted}>{label}</Text>
    </View>
  );
}

const styles = StyleSheet.create({
  screen: { flex: 1, backgroundColor: colors.bg },
  content: { padding: 20, gap: 14, paddingBottom: 48 },
  card: {
    backgroundColor: colors.card,
    borderRadius: 16,
    borderWidth: 1,
    borderColor: colors.line,
    padding: 16,
    gap: 8,
  },
  title: { color: colors.text, fontSize: 22, fontWeight: "700" },
  muted: { color: colors.muted, fontSize: 14, lineHeight: 20 },
  banner: { borderRadius: 12, padding: 12 },
  bannerText: { fontSize: 14, lineHeight: 20 },
  btn: { borderRadius: 12, paddingVertical: 14, paddingHorizontal: 16, borderWidth: 1, alignItems: "center" },
  btnText: { fontSize: 16, fontWeight: "700" },
  field: { gap: 6 },
  label: { color: colors.muted, fontSize: 13 },
  input: {
    color: colors.text,
    backgroundColor: "#0E1426",
    borderRadius: 12,
    borderWidth: 1,
    borderColor: colors.line,
    paddingHorizontal: 12,
    paddingVertical: 12,
    fontSize: 16,
  },
  inputLocked: { opacity: 0.7 },
  busy: { flexDirection: "row", alignItems: "center", gap: 10 },
});
