/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx,ts,tsx}'],
  theme: {
    extend: {
      colors: {
        obsidian: '#060B18',
        panel: '#0D1426',
        panelHover: '#131D36',
        borderSubtle: '#1E293B',
      },
    },
  },
  plugins: [],
}
