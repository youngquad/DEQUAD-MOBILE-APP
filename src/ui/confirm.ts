import { Alert, Platform } from 'react-native';

/**
 * Ask before a destructive action. React Native Web's Alert ignores buttons, so on
 * web this falls back to the browser's confirm dialog.
 */
export function confirmDestructive(title: string, message: string, action: string, onConfirm: () => void) {
  if (Platform.OS === 'web') {
    if (globalThis.confirm?.(`${title}\n\n${message}`)) onConfirm();
    return;
  }
  Alert.alert(title, message, [
    { text: 'Cancel', style: 'cancel' },
    { text: action, style: 'destructive', onPress: onConfirm },
  ]);
}
