import { Stack } from "expo-router";
import { StatusBar } from "expo-status-bar";
import { SessionProvider } from "../session";
import { colors } from "../ui";

export default function Layout() {
  return (
    <SessionProvider>
      <StatusBar style="light" />
      <Stack
        screenOptions={{
          headerStyle: { backgroundColor: colors.bg },
          headerTintColor: colors.text,
          headerShadowVisible: false,
          contentStyle: { backgroundColor: colors.bg },
        }}
      >
        <Stack.Screen name="index" options={{ title: "PQ Vault" }} />
        <Stack.Screen name="create" options={{ title: "Create vault" }} />
        <Stack.Screen name="deposit" options={{ title: "Deposit" }} />
        <Stack.Screen name="spend" options={{ title: "Spend" }} />
        <Stack.Screen name="close" options={{ title: "Close vault" }} />
        <Stack.Screen name="backup" options={{ title: "Seed backup" }} />
      </Stack>
    </SessionProvider>
  );
}
