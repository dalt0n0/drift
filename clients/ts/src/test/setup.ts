import { cleanup } from '@testing-library/react'
import { afterEach, vi } from 'vitest'

// jsdom has no dialogs
HTMLDialogElement.prototype.showModal = function () { this.open = true }
HTMLDialogElement.prototype.close = function () { this.open = false }

afterEach(() => {
  cleanup()
  localStorage.clear()
  vi.restoreAllMocks()
})
