import { useOutletContext } from 'react-router-dom'
import type { Engagement, User } from '../types'

export const useUser = () => useOutletContext<{ user: User }>().user
export const useEngagement = () => useOutletContext<{ user: User; engagement: Engagement }>()
