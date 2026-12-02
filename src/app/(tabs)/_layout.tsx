import { Tabs } from 'expo-router';
import React from 'react';
import { Text, type ColorValue } from 'react-native';
import { colors } from '../../ui/components';

const icon = (glyph: string) => ({ color }: { color: ColorValue }) => (
  <Text style={{ color, fontSize: 18 }} accessibilityElementsHidden>
    {glyph}
  </Text>
);

export default function TabsLayout() {
  return (
    <Tabs screenOptions={{ headerShown: false, tabBarActiveTintColor: colors.primary }}>
      <Tabs.Screen name="index" options={{ title: 'Today', tabBarIcon: icon('◎') }} />
      <Tabs.Screen name="insights" options={{ title: 'My patterns', tabBarIcon: icon('∿') }} />
      <Tabs.Screen name="support" options={{ title: 'Support', tabBarIcon: icon('♡') }} />
      <Tabs.Screen name="privacy" options={{ title: 'Privacy', tabBarIcon: icon('⚿') }} />
    </Tabs>
  );
}
